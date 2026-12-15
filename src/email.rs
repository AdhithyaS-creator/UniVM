//! Optional email delivery of the digest over SMTP.
//!
//! Configured entirely through environment variables, so credentials never
//! live in the code or the repository (in GitHub Actions they come from
//! encrypted repository secrets):
//!
//! | Variable | Example | Required |
//! |---|---|---|
//! | `UNIVM_SMTP_HOST` | `smtp.gmail.com` | yes (email is off without it) |
//! | `UNIVM_SMTP_PORT` | `587` | no (defaults by security mode) |
//! | `UNIVM_SMTP_SECURITY` | `starttls` (default), `tls`, or `none` | no |
//! | `UNIVM_SMTP_USER` / `UNIVM_SMTP_PASSWORD` | | no (some servers need none) |
//! | `UNIVM_EMAIL_FROM` | `UniVM <alerts@example.com>` | yes |
//! | `UNIVM_EMAIL_TO` | `a@example.com, b@example.com` | yes |
//!
//! `none` sends unencrypted and is only meant for local test servers.

use anyhow::{Context, Result, bail};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// Plain connection upgraded with STARTTLS (usually port 587).
    StartTls,
    /// TLS from the start (usually port 465).
    Tls,
    /// No encryption. Local test servers only.
    None,
}

#[derive(Debug, Clone)]
pub struct EmailConfig {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub credentials: Option<(String, String)>,
    pub from: Mailbox,
    pub to: Vec<Mailbox>,
}

impl EmailConfig {
    /// Read configuration from the environment. `Ok(None)` means email is
    /// not configured (no `UNIVM_SMTP_HOST`), which is not an error.
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_lookup(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let Some(host) = get("UNIVM_SMTP_HOST") else {
            return Ok(None);
        };
        let security = match get("UNIVM_SMTP_SECURITY")
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("starttls") => Security::StartTls,
            Some("tls") => Security::Tls,
            Some("none") => Security::None,
            Some(other) => {
                bail!("UNIVM_SMTP_SECURITY must be starttls, tls or none, not {other:?}")
            }
        };
        let port = match get("UNIVM_SMTP_PORT") {
            Some(p) => p
                .trim()
                .parse()
                .context("UNIVM_SMTP_PORT is not a port number")?,
            None => match security {
                Security::StartTls => 587,
                Security::Tls => 465,
                Security::None => 25,
            },
        };
        let credentials = match (get("UNIVM_SMTP_USER"), get("UNIVM_SMTP_PASSWORD")) {
            (Some(u), Some(p)) => Some((u, p)),
            (None, None) => None,
            _ => bail!("set both UNIVM_SMTP_USER and UNIVM_SMTP_PASSWORD, or neither"),
        };
        let from: Mailbox = get("UNIVM_EMAIL_FROM")
            .context("UNIVM_EMAIL_FROM is required when UNIVM_SMTP_HOST is set")?
            .parse()
            .context("UNIVM_EMAIL_FROM is not a valid address")?;
        let to: Vec<Mailbox> = get("UNIVM_EMAIL_TO")
            .context("UNIVM_EMAIL_TO is required when UNIVM_SMTP_HOST is set")?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .with_context(|| format!("{s:?} is not a valid address"))
            })
            .collect::<Result<_>>()?;
        if to.is_empty() {
            bail!("UNIVM_EMAIL_TO lists no addresses");
        }
        Ok(Some(Self {
            host,
            port,
            security,
            credentials,
            from,
            to,
        }))
    }
}

/// Send a plain-text email to every configured recipient.
pub async fn send(config: &EmailConfig, subject: &str, body: &str) -> Result<()> {
    let mut builder = Message::builder()
        .from(config.from.clone())
        .subject(subject);
    for to in &config.to {
        builder = builder.to(to.clone());
    }
    let message = builder
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())?;

    let mut transport = match config.security {
        Security::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)?,
        Security::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host)?,
        Security::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host),
    }
    .port(config.port);
    if let Some((user, pass)) = &config.credentials {
        transport = transport.credentials(Credentials::new(user.clone(), pass.clone()));
    }
    transport
        .build()
        .send(message)
        .await
        .with_context(|| format!("sending email via {}:{}", config.host, config.port))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(vars: &[(&str, &str)]) -> Result<Option<EmailConfig>> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        EmailConfig::from_lookup(|k| map.get(k).cloned())
    }

    #[test]
    fn not_configured_is_none() {
        assert!(cfg(&[]).unwrap().is_none());
    }

    #[test]
    fn full_config() {
        let c = cfg(&[
            ("UNIVM_SMTP_HOST", "smtp.example.com"),
            ("UNIVM_SMTP_USER", "u"),
            ("UNIVM_SMTP_PASSWORD", "p"),
            ("UNIVM_EMAIL_FROM", "UniVM <alerts@example.com>"),
            ("UNIVM_EMAIL_TO", "a@example.com, b@example.com"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.port, 587);
        assert_eq!(c.security, Security::StartTls);
        assert_eq!(c.to.len(), 2);
        assert!(c.credentials.is_some());
    }

    #[test]
    fn rejects_bad_config() {
        let base = [
            ("UNIVM_SMTP_HOST", "h"),
            ("UNIVM_EMAIL_FROM", "a@example.com"),
            ("UNIVM_EMAIL_TO", "b@example.com"),
        ];
        assert!(cfg(&[base[0], base[1]]).is_err(), "missing recipient");
        assert!(cfg(&[base[0], base[1], ("UNIVM_EMAIL_TO", "not an address")]).is_err());
        assert!(cfg(&[base[0], base[1], base[2], ("UNIVM_SMTP_USER", "only-user")]).is_err());
        assert!(cfg(&[base[0], base[1], base[2], ("UNIVM_SMTP_SECURITY", "ssl3")]).is_err());
        let c = cfg(&[base[0], base[1], base[2], ("UNIVM_SMTP_SECURITY", "none")])
            .unwrap()
            .unwrap();
        assert_eq!(c.port, 25);
    }
}
