# Spec: asset-aware priority

Tell the owner of an inventory what to fix first on each asset, and why.

## Requirements

**Priority**

- Rank each asset's findings using known exploitation, asset criticality, EPSS
  and severity.
- Use clear levels (act now, soon, scheduled, monitor), not a made-up score.
- Show a one-line reason for each, e.g. "exploited, on a high-criticality asset".
- Accept only `high`, `medium` or `low` for criticality. If it's missing, treat
  it as medium and say so.
- An uncertain asset match says "confirm version" in the reason.
- Show it in the `assets` command, asset alerts and the dashboard asset panel.

**Triage follow-ups**

- `assets` hides handled findings; `--show-handled` shows them.
- An accepted finding returns to open if its severity rises to Critical.
- Decisions still never appear in exports, the dashboard or issues.

## Levels

The first row that fits decides the level:

| Finding | High asset | Medium asset | Low asset |
|---|---|---|---|
| Known-exploited | act now | soon | soon |
| EPSS 10% or more | soon | soon | scheduled |
| Critical severity | soon | scheduled | scheduled |
| High severity | scheduled | scheduled | monitor |
| Anything else | monitor | monitor | monitor |

- EPSS is the estimated chance of exploitation in the next 30 days.
- Within a level: exploited first, then EPSS, then severity, then newest.
- A priority belongs to a finding on one asset. The same CVE can be "act now" on
  one asset and "soon" on another.

## Reasons

- `exploited, on a high-criticality asset`
- `12.3% chance of exploitation within 30 days, on a low-criticality asset`
- `critical severity, on a medium-criticality asset (criticality not set)`
- `exploited, on a high-criticality asset, confirm version`

"Confirm version" is added whenever the installed version could not be checked
against the vendor's data. It does not lower the level: the match may be real.
A match made by product name instead of order number, but with an affected
version, says "matched by name".

## Where it shows

- `assets`: findings in priority order with level and reason, and a count per
  level for each asset. `--json` has both fields too.
- `assets` lists Critical, High and exploited findings, plus any other finding
  above "monitor": one with a high EPSS can be urgent before it is scored High.
- `assets` hides handled findings in the JSON as well. With `--show-handled`,
  each row also gives its status.
- `update --inventory`: under each change in the terminal, and in the "Your
  assets" column of the digest (the two most urgent assets, then a count, to
  stay under GitHub's size limit). The digest keeps its existing order.
- Dashboard: counts per level on each asset card, the level in the "Our assets"
  column, the reason in the row details, and priority order when an asset is
  selected.

## Triage

- An acceptance also ends when severity becomes Critical after it was made.
  Accepting a finding that is already Critical holds until expiry.
- It alerts as SEVERITY UP, even if the finding had no severity before, or the
  new severity comes from a source being read for the first time.
- Schema version 4 records whether a finding was Critical when it was decided.
  For decisions made before the upgrade this is unknown, so an accepted finding
  that is Critical now returns to open once, to be decided again. Nothing
  changed in the feeds, so this is not an alert: `update` prints a reminder in
  the terminal, as it does for expired acceptances.
- Export and digest code never receives decisions. Priorities are computed from
  the finding and the inventory alone, so they can't reveal one.

**Known limit:** a reopened finding can alert where an untouched one would stay
silent (a first severity, or a source's first import). The digest never mentions
the decision, but a reader who knows this rule could infer one. The public
workflow has its own database without decisions, so its issues are unaffected.

## Compatibility

- An inventory with any other criticality (including `High` or an empty string)
  now fails to load, with an error naming the allowed values.

Not included: custom rules or thresholds, due dates, editing from the dashboard.
