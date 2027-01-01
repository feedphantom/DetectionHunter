# Changelog

All notable changes to DetectionHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- Changelog check: corrected the grep pattern so added `Unreleased`
  entries are detected.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Added

- «Ya visto en la suite» panel (tanda 4): Results checks the shared
  local index for prior mentions of the run's IP/domain/hash
  indicators and any CVE in finding entity values (finding matches
  first, then unmatched inputs; max 10 entities with an on-screen note
  when the run carries more). Hostnames, users, paths and command
  fragments are never checked. Reuses hunter-shared
  `find_prior_mentions` / `render_prior_mentions` as InfoHunter does:
  read-only, no network, no automatic attribution; this run's own
  indexed findings are excluded, and a missing index renders an honest
  empty panel without creating anything.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [1.2.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

### Added

- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.
- Sigma draft validation and testing: local schema check (required
  fields, enums, UUID, ISO date, known modifiers, condition
  identifiers), evaluation of each draft against the analysed example
  events (matched / no match / not evaluable when the field was not
  retained), and ATT&CK coverage of the drafts against the DH
  catalogue, all shown in the Sigma panel (ES/EN). Draft dates now use
  the Sigma specification 2.x `YYYY-MM-DD` format, and DNS IoC drafts
  match the trailing-root-dot spelling too. The local check is not
  pySigma or a backend converter.
- More log formats, bounded and synthetic-tested: Sysmon/Windows event
  XML (WEF/`wevtutil`, DTD/ENTITY rejected), Windows Event Forwarding /
  Winlogbeat JSON, CEF, LEEF 1.0/2.0, Zeek JSON/TSV and Suricata EVE
  JSON. Network formats normalize to network/hash fields for exact IoC
  matching and do not fire host hypotheses without process telemetry.
- Downloadable detection report (PDF and standalone HTML, ES/EN) on
  the shared Hunter template: executive summary, hypotheses and IoC
  matches with bounded evidence (capped at 200 findings, truncation
  stated), experimental Sigma drafts and limitations. Findings stay
  marked unverified; original records are never embedded.
- TLP classification selector (CLEAR/GREEN/AMBER/RED, default AMBER)
  for downloads: report banner/watermark/metadata, bundle metadata
  and Sigma rule comments/zip readme. Sharing instruction only; CSV
  carries no TLP mark. Adds `reportlab==4.4.4`.
- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux.

### Changed

- Documentation cleanup: `CONTRIBUTING.md`, `RELEASING.md` and
  `docs/` no longer describe `hunter_common.py`/`hunter_bridge.py` as
  vendored copies guarded by a shared-code manifest; they now reflect
  the `hunter-shared` v0.1.1 package pinned by full commit SHA with
  thin local compatibility shims.
- Updated the shared `hunter-shared` package pin from v0.1.0 to
  v0.1.1 (full commit SHA in `requirements.txt`,
  `requirements-lock.txt` and `pyproject.toml`): the suite branding
  helpers (`BRAND`, `SUITE_URL`, `brand_css`, brand header/footer,
  `setup_page`) now come from `hunter_shared.ui`, so
  `hunter_common.py` is a thin compatibility shim re-exporting them
  with this checkout as `base_dir` for icon/VERSION resolution.
  Bundle/index contract unchanged; rollback is reverting this change.
- Pilot migration to the shared `hunter-shared` package (v0.1.0,
  pinned by full commit SHA in `requirements.txt`,
  `requirements-lock.txt` and `pyproject.toml`): `hunter_bridge.py`
  is now a thin compatibility shim and the bundle contract in
  `hunter_common.py` is re-exported from the package, so
  `shared_code_manifest.json` is retired in favour of a pin test.
  The suite branding helpers stayed local in `hunter_common.py`
  until `hunter-shared` v0.1.1 shipped them (see above).
  Bundle/index contract unchanged; rollback is reverting this change.
- Fixed the CaseHunter handoff import (`render_case_handoff` lives
  in `hunter_bridge`, not `hunter_common`); the swallowed
  `ImportError` meant the handoff expander never rendered.

## [1.1.0] - 2026-12-17

### Added

- Direct EVTX ingest through a bounded, standard-library-only BinXML
  reader (templates, substitutions, arrays, nested fragments, common
  value types). Undecodable records are skipped with visible warnings
  instead of being guessed; CRC mismatches warn without blocking;
  the 10 MiB / 25,000-record limits still apply.
- Linux `auth.log`/`secure` ingest: sshd/sudo/su syslog lines (ISO or
  BSD timestamps) normalized into the shared event model, with other
  programs and unrecognized lines counted as warnings. BSD/naive
  timestamps are never promoted to absolute times.
- DH-011 SSH brute-force hypothesis: at least 10 sshd failures from
  one source IP against one host within 10 minutes, with bounded
  evidence and a payload-free, low-level Sigma draft that requires
  backend correlation to express the threshold.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- PowerShell `-enc` decoding as evidence and Office-chain temporal correlation (DH-010).
- Experimental Sigma draft rules exported from real findings.
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

## [1.0.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
