//! Shared HTTP client with the defences every source needs.
//!
//! - **Retries with backoff.** Rate limiting (429) and temporary server
//!   errors (500, 502, 503, 504) or network failures are retried up to
//!   [`MAX_ATTEMPTS`] times. A `Retry-After` header from the server is
//!   honoured (capped at [`MAX_RETRY_AFTER`]); otherwise the wait doubles each
//!   time (1 s, 2 s, 4 s…) with random jitter, so parallel requests don't
//!   retry in lockstep.
//! - **Size cap.** Responses larger than [`MAX_BODY_BYTES`] are rejected
//!   while streaming, so a hostile or broken feed can't exhaust memory.
//! - **HTTPS-only redirects.** A redirect to a non-HTTPS URL is refused, so a
//!   feed can't be downgraded to plain HTTP mid-request.
//! - **Timeouts** for connecting and for the whole request.

use anyhow::{Context, Result, bail};
use reqwest::{Client, StatusCode, redirect};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_ATTEMPTS: u32 = 4;
pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const BASE_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(30);
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

pub fn client() -> Result<Client> {
    build(false)
}

fn build(no_proxy: bool) -> Result<Client> {
    let policy = redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("too many redirects")
        } else if attempt.url().scheme() != "https" {
            attempt.error("refusing redirect to a non-HTTPS URL")
        } else {
            attempt.follow()
        }
    });
    let mut b = Client::builder();
    if no_proxy {
        b = b.no_proxy();
    }
    Ok(b.user_agent(concat!(
        "univm/",
        env!("CARGO_PKG_VERSION"),
        " (+https://github.com/AdhithyaS-creator/UniVM)"
    ))
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(60))
    .redirect(policy)
    .build()?)
}

fn retryable_status(s: StatusCode) -> bool {
    matches!(s.as_u16(), 429 | 500 | 502 | 503 | 504)
}

/// Wait before retry number `attempt` (1-based): Retry-After if given and
/// not zero, else exponential backoff with up to 50% jitter. Servers send
/// zero during outages; obeying it would use up every attempt at once.
fn delay(attempt: u32, retry_after: Option<Duration>) -> Duration {
    if let Some(ra) = retry_after.filter(|ra| !ra.is_zero()) {
        return ra.min(MAX_RETRY_AFTER);
    }
    let exp = BASE_DELAY
        .saturating_mul(1 << (attempt - 1).min(10))
        .min(MAX_DELAY);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let jitter = exp.mul_f64((nanos % 500) as f64 / 1000.0);
    exp + jitter
}

fn parse_retry_after(value: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    // Only the "seconds" form; HTTP-date values fall back to backoff.
    value?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

/// GET a URL as text. `Ok(None)` for 404 (useful when "not published yet" is
/// a normal answer); retryable failures are retried; anything else is an error.
pub async fn get_text_opt(client: &Client, url: &str) -> Result<Option<String>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let outcome = client.get(url).send().await;
        let (retry, reason, retry_after) = match outcome {
            Ok(resp) if resp.status() == StatusCode::NOT_FOUND => return Ok(None),
            Ok(resp) if resp.status().is_success() => {
                return read_capped(resp, url).await.map(Some);
            }
            Ok(resp) if retryable_status(resp.status()) => {
                let ra = parse_retry_after(resp.headers().get(reqwest::header::RETRY_AFTER));
                (true, format!("HTTP {}", resp.status()), ra)
            }
            Ok(resp) => bail!("GET {url}: HTTP {}", resp.status()),
            Err(e) if e.is_timeout() || e.is_connect() || (e.is_request() && !e.is_redirect()) => {
                (true, e.to_string(), None)
            }
            Err(e) => return Err(e).with_context(|| format!("GET {url}")),
        };
        if !retry || attempt >= MAX_ATTEMPTS {
            bail!("GET {url}: {reason} (gave up after {attempt} attempts)");
        }
        let wait = delay(attempt, retry_after);
        tracing::warn!(%url, %reason, attempt, wait_ms = wait.as_millis() as u64, "retrying");
        tokio::time::sleep(wait).await;
    }
}

/// GET a URL as text; 404 is an error.
pub async fn get_text(client: &Client, url: &str) -> Result<String> {
    get_text_opt(client, url)
        .await?
        .with_context(|| format!("GET {url}: HTTP 404 Not Found"))
}

async fn read_capped(mut resp: reqwest::Response, url: &str) -> Result<String> {
    if resp
        .content_length()
        .is_some_and(|n| n as usize > MAX_BODY_BYTES)
    {
        bail!("GET {url}: response larger than {MAX_BODY_BYTES} bytes");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading {url}"))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            bail!("GET {url}: response larger than {MAX_BODY_BYTES} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).with_context(|| format!("GET {url}: response is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A tiny local HTTP server that answers request N with `responses[N]`
    /// (the last one repeats). Returns its base URL and a request counter.
    async fn server(responses: Vec<String>) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let c = count.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let n = c.fetch_add(1, Ordering::SeqCst);
                let resp = responses[n.min(responses.len() - 1)].clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), count)
    }

    fn resp(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            body.len()
        )
    }

    // Same policies as the real client, minus any system proxy, so requests
    // reach the local test server directly.
    fn test_client() -> Client {
        build(true).unwrap()
    }

    #[tokio::test]
    async fn retries_rate_limit_then_succeeds() {
        let (url, count) = server(vec![
            resp("429 Too Many Requests", "Retry-After: 1\r\n", ""),
            resp("503 Service Unavailable", "Retry-After: 1\r\n", ""),
            resp("200 OK", "", "hello"),
        ])
        .await;
        let body = get_text(&test_client(), &url).await.unwrap();
        assert_eq!(body, "hello");
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn gives_up_after_max_attempts() {
        let (url, count) = server(vec![resp(
            "503 Service Unavailable",
            "Retry-After: 1\r\n",
            "",
        )])
        .await;
        let err = get_text(&test_client(), &url)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("gave up after 4 attempts"), "{err}");
        assert_eq!(count.load(Ordering::SeqCst), MAX_ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn client_errors_are_not_retried() {
        let (url, count) = server(vec![resp("403 Forbidden", "", "")]).await;
        assert!(get_text(&test_client(), &url).await.is_err());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn not_found_is_none() {
        let (url, _) = server(vec![resp("404 Not Found", "", "")]).await;
        assert_eq!(get_text_opt(&test_client(), &url).await.unwrap(), None);
        assert!(get_text(&test_client(), &url).await.is_err());
    }

    #[tokio::test]
    async fn redirect_to_plain_http_is_refused() {
        let (target, _) = server(vec![resp("200 OK", "", "downgraded")]).await;
        let (url, _) = server(vec![resp(
            "302 Found",
            &format!("Location: {target}/x\r\n"),
            "",
        )])
        .await;
        let err = get_text(&test_client(), &url).await.unwrap_err();
        assert!(format!("{err:#}").contains("non-HTTPS"), "{err:#}");
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let (url, _) = server(vec![header]).await;
        let err = get_text(&test_client(), &url)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("larger than"), "{err}");
    }

    #[test]
    fn backoff_grows_and_respects_retry_after() {
        assert!(
            delay(1, None) >= Duration::from_secs(1)
                && delay(1, None) < Duration::from_millis(1500)
        );
        assert!(delay(3, None) >= Duration::from_secs(4));
        assert!(delay(10, None) <= MAX_DELAY + MAX_DELAY / 2);
        assert_eq!(
            delay(1, Some(Duration::from_secs(7))),
            Duration::from_secs(7)
        );
        assert_eq!(delay(1, Some(Duration::from_secs(3600))), MAX_RETRY_AFTER);
        // "Retry-After: 0" must not burn every attempt within milliseconds.
        assert!(delay(1, Some(Duration::ZERO)) >= Duration::from_secs(1));
    }
}
