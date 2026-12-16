# Test fixtures

Saved copies of real-format input files, so parsers can be tested without network access.

| File | Origin |
|---|---|
| `kev_sample.json` | 5 entries from CISA's Known Exploited Vulnerabilities catalog (`cisagov/kev-data`) |
| `cisco-sa-20180328-smi2.json`, `bsi-2022-0001.json`, `rhsa-2021_5186.json` | CSAF 2.0 examples from the OASIS CSAF TC repository (`oasis-tcs/csaf`, `csaf_2.0/examples/csaf`) |
| `bsi-2022-0001-csaf21.json` | CSAF 2.1 example from `oasis-tcs/csaf` (`csaf_2.1/examples/csaf`) |
| `rolie_feed.json` | ROLIE feed example from `oasis-tcs/csaf` (`csaf_2.0/examples/ROLIE`) |
| `cve_record_adp_only.json`, `cve_record_cna_v4.json` | CVE records (CVE JSON 5) from `CVEProject/cvelistV5`: CVE-2021-44228 (score only from CISA-ADP) and CVE-2026-140097 (CNA CVSS v4) |
| `epss_response.json` | Example response from the FIRST EPSS API documentation (https://api.first.org/epss/) |
| `cisa-icsa-26-349-04.json` | CISA ICS advisory ICSA-26-349-04 (Schneider Electric) from `cisagov/CSAF` (`csaf_files/OT/white`) |
| `schneider-sevd-2026-341-01.json` | Schneider Electric CSAF advisory SEVD-2026-341-01 (`https://www.se.com/.well-known/csaf/`) |
| `fortinet-fg-ir-26-292.json`, `fortinet-rss.xml` | Fortinet PSIRT CSAF advisory FG-IR-26-292 and IR advisories RSS feed (`filestore.fortinet.com/fortiguard`) |
| `moxa-list.html`, `moxa-mpsa-262370.html`, `moxa-mpsa-267410.html` | Moxa security advisory list and two advisory pages (`www.moxa.com`), with scripts and styles removed |
