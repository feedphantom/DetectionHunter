# DetectionHunter

<img src="assets/detectionhunter-icon.svg" width="72" alt="DetectionHunter icon">

[![Tests](https://github.com/feedphantom/DetectionHunter/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/feedphantom/DetectionHunter/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local Hunter Suite application for reviewing Windows and Sysmon exports, native EVTX files and Linux `auth.log`/`secure` logs, searching for indicators, and generating explainable hypotheses. Spanish and English UI. No API keys or network connection are required for analysis or the demo. Documentation links open only when the user follows them.

A finding is an investigative lead; it does not confirm an intrusion. An IoC match alone does not establish that the indicator or event is malicious. No matches do not prove that a system is clean.

![DetectionHunter results view with the synthetic demo analyzed](assets/detectionhunter-overview.png)

![DetectionHunter second view](assets/detectionhunter-second-view.png)

## Part of the Hunter suite

DetectionHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [APTHunter](https://github.com/feedphantom/APTHunter) — MITRE ATT&CK group and technique context
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [DetectionHunter releases](https://github.com/feedphantom/DetectionHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8511`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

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
2. Under **Results**, you’ll see 12 findings across 14 events: three IoC matches and nine single-event hypotheses. The DH-001 finding shows its `-EncodedCommand` payload decoded as text evidence (`Write-Output 'DEMO'`). The first four records are controls with no findings, including similar-looking values that should not match. The DH-010 temporal correlation does not fire on the demo; `examples/correlation-chain.jsonl` is a separate synthetic Office → PowerShell → DNS/network chain you can load as a normal export, and the **Load and analyze auth.log example (DH-011)** button loads the synthetic `examples/linux-auth.log` SSH failure pattern.
3. Filter by rule/severity and select a finding. Its details show the file, record number, matched field, explanation, and minimized event projection.
4. Pick a TLP classification (TLP:CLEAR/GREEN/AMBER/RED, default TLP:AMBER) and download visible findings as CSV, `hunter.bundle/v1`, a PDF or standalone HTML detection report (executive summary, hypotheses/IoC matches with bounded evidence, Sigma drafts, limitations; capped at 200 findings/50 Sigma drafts with truncation stated), or experimental Sigma draft rules derived from them (see below). TLP is printed in the report banner/watermark and metadata, in bundle metadata and as a Sigma comment; it is a sharing instruction, not encryption, and CSV carries no TLP mark. **Exchange** lets you download the full run and import indicators from other suite applications.
5. For real data, load your own export, optionally paste indicators, and click **Validate and analyze**. An invalid upload preserves the previous result and displays an error.

Under **Results** or **Exchange**, **Add to case** lets you choose an open case published by CaseHunter and send the visible findings (or the full run from Exchange). The delivery is saved in the local queue even when CaseHunter is closed; it is imported when CaseHunter opens. Content-based IDs are preserved, and resending to the same case is deduplicated. Delivery status shows sent items and errors. If there are no cases yet, open CaseHunter and create one.

Results also shows a **«Ya visto en la suite» / “Already seen in the suite”** panel: prior mentions of the run's IP/domain/hash indicators and any CVE in finding entity values (max 10, finding matches first) in the shared local index, via hunter-shared `find_prior_mentions`. Read-only and offline, never automatic attribution; hostnames/users/paths/commands are never checked, this run's own findings are excluded, and a missing index stays an honest empty panel.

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

One file at a time, up to **10 MiB** and **25,000 records**; each field can contain up to 32,768 characters and each object up to 16 levels and 2,000 nodes. Text formats use UTF-8 encoding (with or without BOM) or UTF-16 with BOM. Malformed JSON/CSV input is rejected; invalid JSONL/CSV rows are not silently skipped. EVTX and auth.log are different by design: individual undecodable records/lines are skipped **with a visible warning** so one corrupt record cannot hide the rest of the file, and the analysis only fails when nothing at all could be decoded.

- **JSON:** an event object, a list of objects, or a list under `Events`, `events`, `records`, `Records`, or `value`.
- **JSONL / NDJSON:** one object per line; blank lines are ignored. Errors identify the line.
- **CSV:** a header, comma/semicolon/tab delimiters, and standard quoted values. Duplicate headers and rows with a different number of columns are rejected.
- **EVTX:** read directly by a bounded, standard-library-only BinXML reader (no native dependency): container/chunk/record framing, template instances with inline or chunk-cached definitions, normal/optional substitutions, dependency identifiers, arrays, nested BinXML values and the common value types (strings, integers, GUID, FILETIME/SYSTEMTIME, SID, hex integers, bounded binary hex). Honest limits: it is not a complete EVTX implementation — unknown tokens/value types, malformed offsets or truncated structures make that record be skipped with a warning, never guessed; header/record CRC-32 mismatches warn but do not block parsing (dirty logs carry stale checksums); provider message strings are not in the file and are never invented; and the 10 MiB / 25,000-record limits still apply, so a large production `.evtx` usually has to be split or exported to JSON/CSV first. If no record decodes, ingest fails with the warnings plus that export guidance.
- **Sysmon/Windows event XML (`.xml`, WEF/`wevtutil` exports):** one `<Event>` or a wrapped list, with `System` (provider, EventID, channel, computer, time) and `EventData`/`UserData` fields. DTD/ENTITY declarations are rejected. Synthetic example: `examples/sysmon-wef.xml`.
- **Windows Event Forwarding / Winlogbeat JSON:** records with a `winlog` object (`event_id`, `provider_name`, `channel`, `computer_name`, `event_data`) inside JSON/JSONL are lifted into the same model; the detection is reported as a warning.
- **CEF (`.cef`) and LEEF (`.leef`, 1.0 tab and 2.0 custom delimiter):** proxy/firewall records, with or without a syslog prefix. `src`/`dst`/ports/`proto`/`dhost`/`request`/`url`/`fname`/`fileHash`/`msg`/`act`/`cat` map to the network/hash fields; unrecognized lines are skipped with a warning. Synthetic examples: `examples/network.cef`, `examples/network.leef`.
- **Zeek (JSON or TSV `.log` with `#fields` header):** `conn`/`dns`/`http`/`ssl`/`files`-style records; `id.orig_h`/`id.resp_h`, ports, `query`, `host`/`uri`, `server_name`, file name and MD5/SHA-1/SHA-256 map to the network/hash fields. Synthetic example: `examples/zeek-dns.log`.
- **Suricata EVE JSON (JSONL):** `alert`/`dns`/`http`/`tls`/`flow`/`fileinfo` records; signature/category/severity, `dns.rrname`, `http.hostname`/`url`, `tls.sni` and file hashes are kept as evidence context. Synthetic example: `examples/suricata-eve.jsonl`.

Network formats (CEF/LEEF/Zeek/Suricata) carry no process telemetry, so they feed exact IoC matching on the mapped network/hash fields and do **not** fire host hypotheses; absence of a field is never invented. Format detection inside `.log`/`.txt` and JSONL is by content and is reported, so an `auth.log` is still parsed as auth.log.
- **Linux auth.log / secure (`.log` / `.txt`):** syslog lines (ISO with/without zone, or classic BSD `Jan 15 10:04:05`) for **sshd** (including `sshd-session`), **sudo** and **su** are normalized into the same event model (host, user/actor, source IP/port, method, outcome, sudo command as text). Other programs, unrecognized auth lines, malformed lines and lines over 8,192 characters are counted and skipped with warnings. BSD/naive timestamps have no year or zone and are never promoted to an absolute UTC time; they are only compared relatively inside the file (see DH-011). Sudo commands are evidence text only and are never executed.
- JSON from `Get-WinEvent | ConvertTo-Json` may contain only a message or positional properties; those representations are not automatically converted to the required Sysmon fields.

Supported fields include flat fields (`EventID`, `Image`, `CommandLine`, `QueryName`, `ProcessId`/`ProcessGuid`, `DestinationIp`/`DestinationPort`...), `System`/`EventData`, `Event.System`/`Event.EventData`, `EventData.Data` as a list of `{ "@Name": "Image", "#text": "..." }` objects, and several ECS aliases. See `examples/nested-event.json` and `examples/flat-events.csv`.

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
| DH-001 | PowerShell with an encoded command (decoded as evidence) | Sysmon 1 / Security 4688: Image, CommandLine | T1059.001 |
| DH-002 | Rundll32 with JavaScript, URL, or UNC | Sysmon 1 / Security 4688: Image, CommandLine | T1218.011 |
| DH-003 | Office launches an interpreter or execution utility | Sysmon 1 / Security 4688: Image, ParentImage | T1204.002 |
| DH-004 | Change to Run / RunOnce | Sysmon 12/13/14: TargetObject | T1547.001 |
| DH-005 | Service with a modifiable path, UNC, or interpreter | Security 4697 / System 7045: ImagePath / ServiceFileName | T1543.003 |
| DH-006 | Hidden task or task that runs scripts / UNC | Security 4698: TaskContent | T1053.005 |
| DH-007 | Remote service/task creation syntax via sc / schtasks | Sysmon 1 / Security 4688: Image, CommandLine | T1021 |
| DH-008 | Log cleared | Security 1102 / EventLog 104 | T1070.001 |
| DH-009 | LSASS access with PROCESS_VM_READ | Sysmon 10: TargetImage, GrantedAccess | T1003.001 |
| DH-010 | Office → interpreter → connection/DNS chain within 10 minutes | Sysmon 1 / Security 4688 + Sysmon 3/22: Image, ParentImage, Computer, timezone-qualified timestamps, destination/query | T1204.002 |
| DH-011 | SSH brute-force pattern: ≥10 sshd failures from one source IP against one host within 10 minutes | Linux auth.log/secure: sshd `Failed … for` lines with host, source IP, timestamp | T1110 |

The Library documents each rule’s requirements, explanation, and false positives. Administration, deployments, approved macros, EDR, and diagnostic tools may legitimately trigger these hypotheses.

These are eleven custom, static hypotheses — nine per-event rules plus the DH-010 and DH-011 temporal correlations; **this is not a full Sigma engine**. There is no cross-host correlation, memory analysis, script execution, signature analysis, or general parser for arbitrary XML/text messages beyond the bounded readers above (EVTX BinXML, auth.log, Sysmon/WEF event XML, CEF, LEEF, Zeek and Suricata EVE). Severity is a static guideline priority. Patterns do not cover every variation or obfuscation.

### Encoded PowerShell evidence (DH-001)

When a PowerShell process-creation event carries an encoded-command argument (`-e`, `-enc`, `-EncodedCommand`, any unambiguous prefix, `:`/`=` or quoted values), the payload is decoded locally and attached to the finding as `evidence.decoded_powershell`: flag, status, encoding, decoded length, SHA-256 of the encoded and decoded forms, and the decoded text. PowerShell's own encoding (Base64 of UTF-16LE) is preferred, with a labelled UTF-8 fallback for payloads produced by other tools; missing Base64 padding is repaired and noted. The same evidence is attached to any other finding the event produces (for example DH-003 or an IoC match) and to a DH-010 chain anchored on it. A nested encoded command inside the decoded text is decoded up to two levels deep.

Limits, honestly: decoding is text recovery only — the content is **never executed or interpreted**, and a readable payload is not a verdict (legitimate automation also uses `-enc`). Payloads under 16 characters are not treated as encoded commands. Payloads over 16,384 characters, invalid Base64, and bytes that are not UTF-16LE/UTF-8 text are reported as `status: failed` with the reason, while DH-001 still fires on the flag. Decoded text is bounded to 4,000 characters (truncation is flagged) and known secret patterns are redacted, but redaction cannot guarantee every secret is caught: the decoded text travels with the finding into history, bundles, the shared index and CaseHunter, so review it before sharing, exactly like command lines. Sigma drafts never contain the payload or the decoded text.

### Temporal correlation (DH-010)

DH-010 is one deliberately simple chain, evaluated over the whole export: an Office application starts an interpreter/execution utility (the DH-003 pattern) and that same interpreter then makes a network connection (Sysmon 3) or DNS query (Sysmon 22) **on the same host within 10 minutes**. One finding is produced per Office → interpreter start, with `evidence.correlation` listing the chain steps (record numbers, seconds after start, minimized events), the total connection count (at most five connections are copied into evidence), and the observed destinations as entity values.

All guards are required, and missing data means no chain rather than a guess: identical non-empty `Computer`, timezone-qualified timestamps on both events (naive timestamps never correlate), the connection at or after the process creation, the same interpreter image basename, and equal `ProcessGuid`/`ProcessId` whenever both events carry them (the evidence records whether identity rests on GUID, PID, or image alone — image-only matching can conflate two instances of the same interpreter, and PIDs can be reused). Network activity by a child process the interpreter spawned is **not** chained, because Sysmon 3/22 carry no parent image. Approved macros or add-ins fetching data will fire this rule; temporal proximity does not prove a malicious document, a malicious connection, or any attribution. DH-010 produces no Sigma draft, since a single selection cannot express the chain without inventing correlation semantics.

### SSH brute-force pattern (DH-011)

DH-011 groups Linux sshd failures by host, source IP and timestamp basis and fires once per group when at least **10 `Failed … for` lines** fall inside a 10-minute window (the earliest such window). Only those lines count as attempts: OpenSSH also logs `Invalid user` and maximum-attempts lines for the same try, so they are reported as supporting evidence instead of inflating the count. The finding (`evidence.ssh_brute_force`) carries the attempts in window, total failures from that source in the file, distinct target users (at most ten shown), methods, supporting-line count, event indices (at most twenty shown) and whether an `Accepted …` line from the same IP followed within 60 minutes after the window — that raises the severity from medium to high. Target usernames and the source IP are part of this evidence, so review them before sharing, like command lines.

Timestamp honesty: ISO timestamps with a zone are compared absolutely; BSD/naive timestamps (no year, no zone) are compared only as a relative window inside the file, with December→January rollover tracked in file order, and are never exported as an absolute time. The two bases are never mixed in one group. NAT or a proxy aggregating many users, vulnerability scanners, clients retrying with stale credentials and authorized testing all produce the same pattern; a DH-011 finding does not prove compromise and does not attribute the source IP to an actor. Sudo/su records are normalized for context and indicator matching but have no hypothesis of their own.

Primary references: [Sysmon and its events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Windows advanced audit policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [Task Scheduler event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698), and [MITRE ATT&CK](https://attack.mitre.org/).

## Sigma draft export

Under **Results** (visible selection) or **Exchange** (full run), **Sigma rules (experimental drafts)** turns real findings from the current analysis into Sigma YAML drafts. Preview a rule, download it individually as `.yml`, or download all of them as a zip with a review readme. Nothing is generated from findings that did not fire, enrichment findings never produce rules, and neither do DH-010 correlation findings (a temporal chain is not a single Sigma selection). DH-011 findings do produce a draft, but only a single-event sshd failure selection (`logsource: product linux, service sshd`, `message|contains` the observed failure-method phrase such as `Failed password for`) at `level: low`: it contains no source IP, target user or other log payload, and the description states that backend correlation/thresholding must be added to express the 10-in-10-minutes pattern. IoC matches inside auth.log events produce no draft, because the backend field schema for Linux auth logs is not known here and a Windows-shaped selection would be invented.

Each draft is anchored to what was actually observed: an exact IoC match becomes a selection on the matched field (exact for DNS/IP fields, `contains` for command lines, hashes and similar), and each DH hypothesis becomes a selection built from its observed values (for example the observed image file names and the PowerShell encoded-command flag — never the encoded payload). Rules include `title`, a deterministic UUID `id`, `status: experimental`, `description`, `references`, `author`, `date`, `logsource` (`product: windows` plus the observed Sysmon/Security/System service), `detection` with `selection`/`condition`, `falsepositives`, and a `level` following the finding severity. Hypothesis drafts carry an `attack.tXXXX[.XXX]` tag and the MITRE ATT&CK reference; IoC drafts have no ATT&CK tag, because an exact match alone establishes neither a technique nor maliciousness.

Identical observed patterns are deduplicated; different observed combinations stay as separate rules instead of being merged into combinations that were never seen. At most 500 unique drafts are generated per selection — filter the findings to produce the rest. Hostnames and source file names are not included, but rules may contain indicators, paths and command fragments from the analysed events, so review them before sharing.

Every draft is **schema-checked locally** before export (required `title`/`logsource`/`detection`+`condition`, `status`/`level` enums, UUID `id`, ISO `YYYY-MM-DD` date, known value modifiers, condition identifiers that exist) and **tested against the example events of the current analysis** with Sigma selection semantics for the supported modifiers (exact with wildcards, `contains`/`startswith`/`endswith`, `all`, `exists`, `cidr`, numeric comparisons, `re`, and `and`/`or`/`not`/`1 of`/`all of` conditions). The Sigma panel shows valid/invalid, matched / no-match / **not evaluable** (the field was not retained in the normalized event — for example the DH-011 `message` phrase — so the result is not guessed), and the **ATT&CK coverage** of the drafts against the ten-technique DH catalogue, including which techniques are missing and how many IoC drafts carry no technique. This local check mirrors the SigmaHQ specification's required fields and value domains; it is not pySigma, does not fetch the official JSON schema, and a draft that passes can still need field/category tuning in the target backend. The example-event test also caught a real draft bug: DNS IoC drafts now match both `example.test` and `example.test.` (trailing root dot).

Limitations to review before production use: these are drafts, not a full Sigma engine or backend converter. Selections are intentionally narrow (observed `EventID`, exact `GrantedAccess` mask for DH-009), so broaden them deliberately. Task XML is not retained in evidence, so the DH-006 draft is anchored only to the observed task name and downgraded to `level: low`; generalise it from the original task XML. Convert the `service`-based logsource to a Sigma category if your backend prefers that form.

## Persistence and exports

- Original records exist only in the Streamlit process session. Their contents are never executed. Originals are not written to SQLite.
- The **Save local history** checkbox saves up to 20 runs with findings, input indicators, and minimized evidence. It is enabled by default and can be turned off before analysis. The demo is not saved automatically.
- Default database: `data/history.sqlite3` under this application. Change the folder with `DETECTIONHUNTER_DATA_DIR`. If the application is in OneDrive, this folder may be synced; use a local path outside OneDrive when appropriate.
- The Results view lets you load or delete history and discard session data. Deleting history also removes those history IDs from the shared index; a checkbox lets you keep the current session’s findings (enabled by default). Findings imported into CaseHunter remain in their cases. Deletion does not remove source files, downloads, or backups.
- Exports include only a limited set of fields: the original object, user data, credential fields, and task XML are excluded. Strings are bounded and certain password/token patterns are redacted. This filter cannot guarantee detection of every possible secret; review commands, decoded PowerShell text, paths, computer names, and indicators before sharing.
- CSV protects values that could be interpreted as formulas. `hunter.bundle/v1` preserves explanations, the matched field, provenance, and `entity_values` so CaseHunter can import the findings.
- To keep the bundle under the shared limit, analysis stops if the next finding would exceed **5,000 findings or 7 MiB of serialized evidence**. The interface explicitly warns that the analysis is partial and shows the number of events reviewed; split the input to complete the review. A single event may produce multiple matches.

## Validation

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests cover nested and flat formats, invalid CSV/JSONL, limits, normalization, exact IoC boundaries, eleven hypotheses with benign controls (including `-enc` decoding variants, failures, truncation/redaction, nested payloads, DH-010 window/host/identity/timestamp guards and DH-011 threshold/window/grouping guards), incompatible providers, stable finding IDs, redaction, CSV, exchange, SQLite, Sigma draft generation (required fields, ATT&CK tags, value escaping, deduplication, zip package and the rule cap), Sigma schema validation/example-event testing/ATT&CK coverage (all twelve demo drafts valid and matching, schema-error reporting, condition logic, DH-011 not-evaluable), the XML/CEF/LEEF/Zeek/Suricata/WEF parsers against synthetic examples, and the EVTX/auth.log readers against synthetic fixtures generated in code (inline and chunk-cached BinXML templates, optional/dependency/array substitutions, corrupt-record and CRC warnings, sshd/sudo/su normalization and BSD/naive timestamp handling). They do not use the network or execute event commands. Examples use synthetic names and values; they do not represent a real intrusion.

English: Windows/Sysmon export, native EVTX and Linux auth.log triage with exact domain/IP/hash matching, eleven explainable hypotheses (including local `-enc` decoding as text evidence, a same-host Office → interpreter → connection temporal correlation and an SSH brute-force pattern), ES/EN UI, bounded evidence, local history, suite search indexing, experimental Sigma draft export from real findings with local schema validation, example-event testing and ATT&CK coverage, Sysmon/WEF XML, CEF, LEEF, Zeek and Suricata EVE ingest for exact IoC matching, and durable delivery to CaseHunter. Analysis and the synthetic demos work offline. Optional CIRCL known-file and RIPEstat routing queries run only after an explicit button click; their results provide context, not malware verdicts or reputation. The EVTX reader is a bounded BinXML subset, not a complete implementation, and full Sigma semantics are not implemented.

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (74%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (74%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (74%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (74%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, ground rules (local-first,
no automatic attribution, synthetic data only, ES/EN strings) and the PR
checklist. Security reports follow [SECURITY.md](SECURITY.md): private
first, synthetic reproducers only.

## License

MIT License. See [LICENSE](LICENSE).
