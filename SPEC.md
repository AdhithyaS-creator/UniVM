# Spec: triage status

Record a decision on each finding, so handled ones stop asking for attention.

## Requirements

- Statuses: `open` (default), `patched`, `accepted`, `not-affected`.
- `univm triage <CVE>` sets and shows a status.
- `accepted` requires a reason and an expiry date, and returns to `open` when it expires.
- An accepted finding alerts again if it becomes known-exploited.
- `patched` and `not-affected` findings stay quiet.
- `list` and alerts hide handled findings; a flag shows them.
- Decisions stay in the local database and never appear in the public export,
  dashboard, RSS feed or GitHub issues.
- Existing databases upgrade without losing data.

Not included: multiple users, editing from the dashboard, per-asset decisions.

## Details

**Command**

```
univm triage CVE-2026-1234                      # show
univm triage CVE-2026-1234 patched              # set
univm triage CVE-2026-1234 accepted --reason "Isolated network" --until 2027-03-31
univm triage CVE-2026-1234 open                 # clear the decision
```

- The finding must already be in the database, so a mistyped CVE is an error.
  Findings without a CVE use the key that `list` prints.
- `--until` must be a future date and is only valid with `accepted`. The
  acceptance covers that whole day (UTC). `--reason` is optional for the other
  statuses.

**When an acceptance ends**

- It expires, or the finding becomes known-exploited after it was accepted.
  Accepting a finding that is already exploited is allowed and holds until expiry.
- A raised severity alone does not end it.
- Newly exploited: reported as NOW EXPLOITED, like any other finding.
- Expired: back in `list`, and `update` prints a reminder in the terminal until
  there is a new decision. The reminder is not put in the digest, because the
  digest can become a public issue.

**Showing handled findings**

- `list` and `update` take `--show-handled`. The digest (GitHub issue, email)
  leaves handled findings out even with the flag.
- `assets` and `products` are unchanged.

**Privacy**

- `export` ignores decisions completely. Leaving handled findings out would
  reveal the decision, so its output is the same with and without triage.
- Decisions are kept apart from `Finding`, the type that export and the digest use.

**Storage**

- Schema version 3 adds a `triage` table; existing tables are not changed.
- An older UniVM refuses to open an upgraded database, as with earlier upgrades.

**Known limit**

- The scheduled GitHub workflow has its own database, so it can't see local
  decisions. It still opens issues for findings that were handled locally.
