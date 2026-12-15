# DetectionHunter

[![Tests](https://github.com/feedphantom/DetectionHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/DetectionHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local Hunter Suite application for reviewing Windows and Sysmon exports, searching for indicators, and generating explainable hypotheses. Spanish and English UI. No API keys or network connection are required for analysis or the demo. Documentation links open only when the user follows them.

A finding is an investigative lead; it does not confirm an intrusion. An IoC match alone does not establish that the indicator or event is malicious. No matches do not prove that a system is clean.

![DetectionHunter results view with the synthetic demo analyzed](assets/detectionhunter-overview.png)

## Part of the Hunter suite

DetectionHunter is one of six local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all six tools.

## Start

Python 3.11 or later and the dependencies in `requirements.txt` are required. From this folder in PowerShell:

```powershell
.\run.ps1
```

The launcher prepares `.venv` and installs dependencies on first start. To start manually with the environment already prepared:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8511
```

You can also use the launcher supplied with the application. Keep the server bound to localhost for local use. Administrator privileges are not required. The app does not monitor the system or collect telemetry on its own.

## First analysis

1. Under **Analysis**, click **Load and analyze demo**. The demo is synthetic and inert: it is read as text only.
2. Under **Results**, you’ll see 12 findings across 14 events: three IoC matches and nine hypotheses. The first four records are controls with no findings, including similar-looking values that should not match.
3. Filter by rule/severity and select a finding. Its details show the file, record number, matched field, explanation, and minimized event projection.
4. Download visible findings as CSV or `hunter.bundle/v1`, or export experimental Sigma draft rules derived from them (see below). **Exchange** lets you download the full run and import indicators from other suite applications.
5. For real data, load your own export, optionally paste indicators, and click **Validate and analyze**. An invalid upload preserves the previous result and displays an error.

Under **Results** or **Exchange**, **Add to case** lets you choose an open case published by CaseHunter and send the visible findings (or the full run from Exchange). The delivery is saved in the local queue even when CaseHunter is closed; it is imported when CaseHunter opens. Content-based IDs are preserved, and resending to the same case is deduplicated. Delivery status shows sent items and errors. If there are no cases yet, open CaseHunter and create one.

When an analysis is produced or history is loaded, DetectionHunter updates the Hub’s local index with findings and minimized evidence. By default, the index and inbox use `HunterSuite/data/exchange.sqlite3` in the sibling folder; `HUNTER_SUITE_DIR` changes that folder. Discarding a session does not remove results already saved in history, the shared index, or cases.

## Explicit OSINT enrichment

Under **Results → Explicit OSINT enrichment**, choose an indicator and click **Query selected indicator**. Only the selected value is sent to the specified public source; analyzing records, loading the demo, or importing a bundle does not trigger external queries. CIRCL and RIPEstat work without a key; AbuseIPDB requires an API key. No additional dependencies are needed.

- [CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/): queries MD5, SHA-1, or SHA-256 against databases of known files. Metadata, matches, and no matches are not malware verdicts. The evidence preserves attribution to CIRCL and its sources.
- [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info): queries the announced prefix and ASN for a public IP address. This provides routing context; it does not prove reputation, host ownership, or attribution.
- [AbuseIPDB](https://docs.abuseipdb.com/#check-endpoint): queries a public IPv4/IPv6 address using the CHECK endpoint. It shows the community abuse score (0–100), number of reports and reporters, most recent report, country, and available network details. You can select a window of 1–365 days, initially 30. A score of zero or no reports does not establish that an IP is safe; the country is the IP’s context and does not attribute it to an attacker.

For AbuseIPDB, enter a key in the query’s hidden field (for the current session only) or set the `ABUSEIPDB_API_KEY` environment variable before starting the app. You can get one from your [AbuseIPDB account](https://www.abuseipdb.com/account/api). The key is sent only in the `Key` header; it is not included in the finding, URL, index, or exports. This integration checks reputation; it does not submit reports. Quotas depend on your account. HTTP 429 is shown as a rate limit, without automatic retries.

Private, reserved, local, and multicast IPs are rejected before querying. Indicator URLs and `.onion` addresses are never visited; domains are not sent to these sources. The app uses a GET request to a fixed HTTPS endpoint, verifies TLS, follows no redirects, performs no automatic retries, uses an eight-second timeout, and limits responses to 256 KiB. A CIRCL or RIPEstat 404 is shown as “no match”; an AbuseIPDB error is not turned into fabricated reputation data. Network, TLS, quota, and format errors are shown without creating fictional results.

The context is added to the run as an `info` finding, unverified and unrated. It retains the query, source, endpoint, documentation, and date. It is included in exports and CaseHunter deliveries, and indexed in the Hub. It remains in the session; it does not modify history that was saved before enrichment. The same query is reused within a run; a new request requires checking **Query this source again**. An identical response keeps the same content-based ID. Tests use simulated fixtures; the demo does not query public sources.

## Input formats

One file at a time, up to **10 MiB** and **25,000 records**; each field can contain up to 32,768 characters and each object up to 16 levels and 2,000 nodes. UTF-8 encoding (with or without BOM) or UTF-16 with BOM. Malformed input is rejected; invalid JSONL/CSV rows are not silently skipped.

- **JSON:** an event object, a list of objects, or a list under `Events`, `events`, `records`, `Records`, or `value`.
- **JSONL / NDJSON:** one object per line; blank lines are ignored. Errors identify the line.
- **CSV:** a header, comma/semicolon/tab delimiters, and standard quoted values. Duplicate headers and rows with a different number of columns are rejected.
- **EVTX:** not supported directly. Export it first to one of the formats above, preserving EventData fields. JSON from `Get-WinEvent | ConvertTo-Json` may contain only a message or positional properties; those representations are not automatically converted to the required Sysmon fields.

Supported fields include flat fields (`EventID`, `Image`, `CommandLine`, `QueryName`...), `System`/`EventData`, `Event.System`/`Event.EventData`, `EventData.Data` as a list of `{ "@Name": "Image", "#text": "..." }` objects, and several ECS aliases. See `examples/nested-event.json` and `examples/flat-events.csv`.

Minimal example object:

```json
{
  "System": {
    "EventID": 22,
    "Provider": {"Name": "Microsoft-Windows-Sysmon"},
    "TimeCreated": {"SystemTime": "2026-01-15T10:04:00Z"},
    "Computer": "DEMO-PC"
  },
  "EventData": {
    "Image": "C:\\Demo\\browser.exe",
    "QueryName": "example.test"
  }
}
```

Preserve the provider and channel. A known provider that differs from the expected one prevents the rule from being applied, even if the EventID matches. If both are missing, Sysmon is inferred for low EventIDs and Windows is inferred for documented Security/System IDs; this can introduce ambiguity. Missing fields reduce coverage and are not proof that activity did not occur.

Timestamps without a time zone or in a non-ISO format are retained as text in the evidence, but `event_at` is exported as blank to avoid asserting an unknown UTC time. ISO timestamps with a time zone are normalized to UTC; PowerShell’s `/Date(milliseconds)/` format is also recognized.

## Indicators

Up to **2,000 indicators** and 256,000 characters of text. Supports domains, IPv4/IPv6, and MD5/SHA-1/SHA-256 hashes. Extracts candidates from text and HTTP(S) URLs, normalizes case, IDNA, trailing DNS dots, IPv6, and `example[.]test` / `hxxps://`. A URL contributes its host, not a full path match. DNS is not resolved and reputations are not queried.

Matches are exact against complete candidates in normalized fields (DNS/network, images, commands, hashes, registry, services, and task actions). `example.com` does not match `sub.example.com`, `example.com.evil`, or `badexample.com`. `10.0.0.1` does not match `10.0.0.10`. Wildcards, user-supplied regex rules, and partial hashes are not supported. Normalization does not attribute a malware family or campaign.

Under **Exchange**, only validated `hunter.bundle/v1` documents are accepted. Compatible values are read from `entities` and `findings[].entity_values`; instructions or code in a bundle are never executed. Entity types other than domain/IP/hash are not converted into indicators based on their label.

## Available hypotheses

| ID | Hypothesis | Required data | ATT&CK |
|---|---|---|---|
| DH-001 | PowerShell with an encoded command | Sysmon 1 / Security 4688: Image, CommandLine | T1059.001 |
| DH-002 | Rundll32 with JavaScript, URL, or UNC | Sysmon 1 / Security 4688: Image, CommandLine | T1218.011 |
| DH-003 | Office launches an interpreter or execution utility | Sysmon 1 / Security 4688: Image, ParentImage | T1204.002 |
| DH-004 | Change to Run / RunOnce | Sysmon 12/13/14: TargetObject | T1547.001 |
| DH-005 | Service with a modifiable path, UNC, or interpreter | Security 4697 / System 7045: ImagePath / ServiceFileName | T1543.003 |
| DH-006 | Hidden task or task that runs scripts / UNC | Security 4698: TaskContent | T1053.005 |
| DH-007 | Remote service/task creation syntax via sc / schtasks | Sysmon 1 / Security 4688: Image, CommandLine | T1021 |
| DH-008 | Log cleared | Security 1102 / EventLog 104 | T1070.001 |
| DH-009 | LSASS access with PROCESS_VM_READ | Sysmon 10: TargetImage, GrantedAccess | T1003.001 |

The Library documents each rule’s requirements, explanation, and false positives. Administration, deployments, approved macros, EDR, and diagnostic tools may legitimately trigger these hypotheses.

These are nine custom, static, per-event rules; **this is not a full Sigma engine**. There is no cross-host temporal correlation, authentication correlation, memory analysis, PowerShell decoding, script execution, signature analysis, or general parser for XML/text messages. Severity is a static guideline priority. Patterns do not cover every variation or obfuscation.

Primary references: [Sysmon and its events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Windows advanced audit policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [Task Scheduler event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698), and [MITRE ATT&CK](https://attack.mitre.org/).

## Sigma draft export

Under **Results** (visible selection) or **Exchange** (full run), **Sigma rules (experimental drafts)** turns real findings from the current analysis into Sigma YAML drafts. Preview a rule, download it individually as `.yml`, or download all of them as a zip with a review readme. Nothing is generated from findings that did not fire, and enrichment findings never produce rules.

Each draft is anchored to what was actually observed: an exact IoC match becomes a selection on the matched field (exact for DNS/IP fields, `contains` for command lines, hashes and similar), and each DH hypothesis becomes a selection built from its observed values (for example the observed image file names and the PowerShell encoded-command flag — never the encoded payload). Rules include `title`, a deterministic UUID `id`, `status: experimental`, `description`, `references`, `author`, `date`, `logsource` (`product: windows` plus the observed Sysmon/Security/System service), `detection` with `selection`/`condition`, `falsepositives`, and a `level` following the finding severity. Hypothesis drafts carry an `attack.tXXXX[.XXX]` tag and the MITRE ATT&CK reference; IoC drafts have no ATT&CK tag, because an exact match alone establishes neither a technique nor maliciousness.

Identical observed patterns are deduplicated; different observed combinations stay as separate rules instead of being merged into combinations that were never seen. At most 500 unique drafts are generated per selection — filter the findings to produce the rest. Hostnames and source file names are not included, but rules may contain indicators, paths and command fragments from the analysed events, so review them before sharing.

Limitations to review before production use: these are drafts, not a Sigma engine, and DetectionHunter never evaluates them. Selections are intentionally narrow (observed `EventID`, exact `GrantedAccess` mask for DH-009), so broaden them deliberately. Task XML is not retained in evidence, so the DH-006 draft is anchored only to the observed task name and downgraded to `level: low`; generalise it from the original task XML. Convert the `service`-based logsource to a Sigma category if your backend prefers that form.

## Persistence and exports

- Original records exist only in the Streamlit process session. Their contents are never executed. Originals are not written to SQLite.
- The **Save local history** checkbox saves up to 20 runs with findings, input indicators, and minimized evidence. It is enabled by default and can be turned off before analysis. The demo is not saved automatically.
- Default database: `data/history.sqlite3` under this application. Change the folder with `DETECTIONHUNTER_DATA_DIR`. If the application is in OneDrive, this folder may be synced; use a local path outside OneDrive when appropriate.
- The Results view lets you load or delete history and discard session data. Deleting history also removes those history IDs from the shared index; a checkbox lets you keep the current session’s findings (enabled by default). Findings imported into CaseHunter remain in their cases. Deletion does not remove source files, downloads, or backups.
- Exports include only a limited set of fields: the original object, user data, credential fields, and task XML are excluded. Strings are bounded and certain password/token patterns are redacted. This filter cannot guarantee detection of every possible secret; review commands, paths, computer names, and indicators before sharing.
- CSV protects values that could be interpreted as formulas. `hunter.bundle/v1` preserves explanations, the matched field, provenance, and `entity_values` so CaseHunter can import the findings.
- To keep the bundle under the shared limit, analysis stops if the next finding would exceed **5,000 findings or 7 MiB of serialized evidence**. The interface explicitly warns that the analysis is partial and shows the number of events reviewed; split the input to complete the review. A single event may produce multiple matches.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover nested and flat formats, invalid CSV/JSONL, limits, normalization, exact IoC boundaries, nine rules with benign controls, incompatible providers, stable finding IDs, redaction, CSV, exchange, SQLite, and Sigma draft generation (required fields, ATT&CK tags, value escaping, deduplication, zip package and the rule cap). They do not use the network or execute event commands. Examples use synthetic names and values; they do not represent a real intrusion.

English: Windows/Sysmon export triage with exact domain/IP/hash matching, nine explainable hypotheses, ES/EN UI, bounded evidence, local history, suite search indexing, experimental Sigma draft export from real findings, and durable delivery to CaseHunter. Analysis and the synthetic demo work offline. Optional CIRCL known-file and RIPEstat routing queries run only after an explicit button click; their results provide context, not malware verdicts or reputation. It does not natively parse EVTX or implement full Sigma semantics.

## License

MIT License. See [LICENSE](LICENSE).
