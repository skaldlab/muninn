# Changelog

## [Unreleased]

### Changed

## [0.6.0] - 2026-12-16

### Added

- GitLab CI support: merge-request note upsert via the Notes API
  (`GITLAB_TOKEN` or `CI_JOB_TOKEN`), scanner defaults that disable
  GitHub Actions–oriented scanners and enable `pipeline-check`, example
  job in `examples/.gitlab-ci.yml`, and e2e coverage with a fake API.

### Changed

- `pipeline-check` scans `.gitlab-ci.yml` with `--pipeline gitlab` (`GL-*`
  rules) in addition to Bitbucket Pipelines YAML.
- Scanner bumps: poutine `1.1.7`, trivy `0.77.0`, semgrep `1.189.0`,
  skillspector `v2.14.0` (hash-locked GitHub source archive).
- checkov remains pinned at `3.2.531`: `3.2.532+` and `3.3.x`/`3.4.x`
  reintroduce transitive `ecdsa` (`>=0.19.0,<1.0.0`), currently affected by
  `PYSEC-2026-1325` / `CVE-2024-23342` with no fixed release yet.
- Suppress transitive `orjson` advisories `PYSEC-2026-4403`–`4406` in
  `muninn.yml` until a PyPI release newer than `3.13.0` lands (pulled in by
  semgrep / skillspector).

## [0.5.1] - 2026-11-29

### Changed

- SkillSpector Docker install now comes from a hash-locked GitHub source
  archive (commit `c323ad4…`, release v2.13.7) instead of PyPI
  `skillspector==2.13.7`, avoiding Dependabot/OSV malware alerts on the
  typosquatted PyPI namespace (`MAL-2026-6561`). Documented in `SECURITY.md`.
- Post-release documentation and metadata alignment (`README`, `SECURITY.md`,
  `action.yml` marketplace description).

## [0.5.0] - 2026-11-27

### Added

- `skillspector` scanner (`skillspector==2.13.7`) for AI agent skill security
  (prompt injection, data exfiltration, MCP tool poisoning, and related
  patterns). Defaults to on; no-ops when the checkout has no skill roots
  (`SKILL.md`, `.claude/skills`, `.agents/skills`, `.cursor/skills`, `skills/`).
  Runs static analysis only (`--no-llm`). Installed in an isolated Python 3.13
  Docker venv because `yara-python` has no cp314 wheels.

### Changed

- CI coverage gate is 96% and merges unit tests with integration runs
  (instrumented `muninn` binary via `GOCOVERDIR`).
- Scanner bumps: osv-scanner `2.7.1`, semgrep `1.187.0`, zizmor `1.33.1`.
- `wcmatch==11.2.0` floor in `requirements-scanners.overrides` (GHSA-53pm-wgxf-c6qf)
  while semgrep still pins `wcmatch<9`.
- checkov remains pinned at `3.2.531`: `3.2.532+` and `3.3.x`/`3.4.x`
  reintroduce transitive `ecdsa` (`>=0.19.0,<1.0.0`), currently affected by
  `PYSEC-2026-1325` / `CVE-2024-23342` with no fixed release yet.

## [0.4.0] - 2026-11-14

### Added

- Bitbucket Cloud Pipelines support via `pipe: docker://ghcr.io/skaldlab/muninn:…`:
  idempotent PR comment upsert, Code Insights report/annotations, example
  pipeline, and `pipe.yml`. GitHub Actions–oriented scanners (`zizmor`,
  `actionlint`, `poutine`) default to off on Bitbucket unless explicitly
  enabled in `muninn.yml`.
- `pipeline-check` scanner (`pipeline-check==1.19.0`) for Bitbucket Pipelines
  YAML security posture (`BB-*` rules). Defaults to on in Bitbucket CI and off
  elsewhere. Installed in an isolated Docker venv (separate from checkov’s
  pinned boto3).
- Bitbucket end-to-end tests (`bitbucket_e2e_test.go` and
  `integration/bitbucket_test.go`) that fake the Cloud API via
  `BITBUCKET_API_URL` (no live Bitbucket credentials required).

### Changed

- CI coverage gate raised from 90% to 95%.
- soupsieve floor raised to >=4.0.0 for GHSA-6655-6qjp-jx7x /
  CVE-2026-126191, GHSA-7g44-g9rc-x53w / CVE-2026-126193, and
  GHSA-mmhr-3c5m-f64f / CVE-2026-126190 (lockfile resolves to 4.1).

## [0.3.15] - 2026-11-08

### Changed

- Docker image scanner updates: trivy `0.76.2`, semgrep `1.184.0`,
  zizmor `1.32.0` (checkov remains at `3.2.531` pending a fixed ecdsa or
  checkov constraint change).
- aiohttp floor raised to >=3.14.5 for GHSA-2g87-pp6c-29x5 and related
  3.14.4 HTTP hardening advisories.
- GitPython floor raised to >=3.2.1 for GHSA-23mf-xhv8-69c2,
  GHSA-83vg-56qc-22m7, GHSA-f9j4-qggq-h239, GHSA-m64x-33q8-m5h7,
  GHSA-w8jc-g24h-crhw, GHSA-fx3j-rwgx-fr94, and GHSA-gq48-pqfc-9p58.
- certifi floor raised to >=2026.10.19 for GHSA-6q48-6c7w-9gw2 /
  PYSEC-2026-4320.
- mcp floor raised to >=1.30.0 (hashed override to 1.30.0) for
  GHSA-5h93-6whr-6q8j, GHSA-84m7-p3x7-pcfv, GHSA-rwrf-2pqf-9j8j, and
  GHSA-w4fh-qvv9-3v23; semgrep still requires `mcp==1.29.0`.
- opentelemetry-api floor raised to >=1.45.1 (hashed OpenTelemetry stack
  override to 1.45.2 / 0.66b2) for GHSA-xcq7-p3pf-p88h; semgrep still
  requires `opentelemetry-api~=1.37.0`.
- Dropped the PyJWT hashed override after semgrep 1.184.0 loosened its
  pin to `pyjwt[crypto]>=2.15.0,<3`; the `pyjwt>=2.15.0` floor remains.

## [0.3.14] - 2026-10-12

### Changed

- Docker image scanner update: osv-scanner `2.7.0`.
- multidict floor raised to >=6.9.1 for GHSA-54p9-h82j-f925
  (CVE-2026-104874 items-view reference leak).

## [0.3.13] - 2026-10-01

### Changed

- Docker image scanner updates: osv-scanner `2.6.0`, trivy `0.75.0`,
  semgrep `1.178.0`, zizmor `1.30.1` (checkov remains at `3.2.531`
  pending a fixed ecdsa or checkov constraint change).
- anyio floor raised to >=4.14.2 for GHSA-82r6-8w77-94w6 and
  GHSA-5p39-cfhj-2xmp (CVE-2026-63374 / CVE-2026-64847); lockfile
  resolves to 4.15.1.
- soupsieve floor raised to >=2.9.0 for GHSA-gjv8-xp57-g29c and
  GHSA-j934-xhv5-fg8f (CVE-2026-86000 / CVE-2026-85999); lockfile
  resolves to 2.10.
- PyJWT floor raised to >=2.15.0 (hashed override to 2.15.1) for
  GHSA-ffc3-869f-jxw9 and related 2.14/2.15 JWT hardening advisories;
  semgrep still requires `pyjwt~=2.13.0`.
- urllib3 floor raised to >=2.8.0 for GHSA-8988-9cw3-xx77,
  GHSA-vxq7-64xx-v4gw, and GHSA-gh4c-6fx4-qh6g; lockfile resolves to 2.8.0.

## [0.3.12] - 2026-09-07

### Changed

- Docker image scanner update: semgrep `1.176.1` (checkov remains at
  `3.2.531` pending a fixed ecdsa or checkov constraint change).
- cryptography floor raised to >=50.0.1; lockfile resolves to 50.0.1.
- GitPython floor raised to >=3.1.59 for GHSA-7833-fr7j-v32q,
  GHSA-284h-m62q-gf8w, GHSA-8mcc-hrx5-hvxc, and GHSA-5xxx-qhh7-9287
  (PYSEC-2026-3785 through PYSEC-2026-3788); lockfile resolves to 3.1.62.
- Go toolchain bumped to 1.27.1 (matches `golang:1.27.1-alpine` builder).

## [0.3.11] - 2026-09-02

### Changed

- Docker image scanner updates: semgrep `1.176.0`, zizmor `1.30.0` (checkov
  remains at `3.2.531` pending a fixed ecdsa or checkov constraint change).

## [0.3.10] - 2026-08-24

### Changed

- Docker image updates: semgrep `1.174.0`, pydantic-settings `2.15.0`,
  `python:3.14.7-slim`.
- asteval floor raised to >=1.0.10 (hashed override) for GHSA-89v8-rhwq-hf77
  (CVE-2026-55244) and GHSA-9w56-46f6-3qhx; checkov 3.2.531 still requires
  asteval 1.0.6.
- Go toolchain bumped to 1.26.6 (matches `golang:1.26.6-alpine` builder).
- checkov remains at `3.2.531` pending a fixed ecdsa or checkov constraint change.

## [0.3.9] - 2026-08-19

### Changed

- Scanner dependency updates: osv-scanner `2.5.1`, trivy `0.74.0`,
  semgrep `1.173.0`.
- checkov remains pinned at `3.2.531`: `3.2.532+` and `3.3.x` reintroduce
  transitive `ecdsa` (`>=0.19.0,<1.0.0`), currently affected by
  `PYSEC-2026-1325` / `CVE-2024-23342` with no fixed ecdsa release yet.
- The secure `aiohttp>=3.14.3` floor remains enforced.
- Removed obsolete semgrep dependency overrides (`click`, `mcp`) after semgrep
  upstream constraint updates; lockfile now resolves to `click 8.4.2` and
  `mcp 1.29.0` without override pins.
- Post-release follow-up: update all user-facing latest-version references
  (website pages, README snippets, and docs examples) to the released tag.

## [0.3.8] - 2026-08-10

### Changed

- Docker image scanner update: osv-scanner 2.5.0 (full osv-scalibr pipeline;
  checkov remains at 3.2.531 pending aiohttp cap lift).
- GitPython floor raised to >=3.1.58 for GHSA-hmq2-w58f-27jc and related
  3.1.58 hardening advisories (path traversal / unguarded git option sinks).

## [0.3.7] - 2026-08-04

### Changed

- GitPython floor raised to >=3.1.55 for GHSA-94p4-4cq8-9g67 (incomplete
  expandvars fix in create_remote / Remote.add).
- cryptography floor raised to >=50.0.0 for GHSA-g6cj-pr64-35w5
  (CVE-2026-69247: PKCS#7 EnvelopedData Bleichenbacher oracle).
- aiohttp floor raised to >=3.14.3; scanner lockfile recompiled with click 8.3.3
  and mcp 1.28.1 security overrides.
- Docker image scanner updates: trivy 0.73.0, semgrep 1.172.0, zizmor 1.29.0
  (checkov remains at 3.2.531 pending aiohttp cap lift; 3.2.533+ also caps
  `aiohttp<3.14`).

## [0.3.6] - 2026-07-22

### Changed

- Docker image scanner updates: zizmor 1.28.0 (replaces yanked 1.27.0);
  GitPython floor raised to >=3.1.52 for checkov-transitive GHSA highs
  (checkov remains at 3.2.531 pending aiohttp cap lift).
- Go toolchain bumped to 1.26.5.

## [0.3.5] - 2026-07-20

### Changed
- Docker image scanner updates: semgrep 1.170.0, zizmor 1.27.0 (checkov
  remains at 3.2.531 pending aiohttp cap lift).

## [0.3.4] - 2026-07-04

### Changed
- Docker image scanner updates: osv-scanner 2.4.0, trivy 0.72.0, semgrep
  1.168.0, zizmor 1.26.1 (checkov remains at 3.2.531 pending aiohttp cap lift).

## [0.3.3] - 2026-06-17

### Changed
- Trivy default severity is now all levels (`UNKNOWN` through `CRITICAL`) instead
  of `CRITICAL` and `HIGH` only. osv-scanner and trivy now overlap on
  medium/low advisories by default so cross-scanner dedup and `Detected by`
  work without extra config. Consumers can narrow the Trivy scan with
  `scanners.trivy.severity`; `fail-on` still controls which findings fail the run.

## [0.3.2] - 2026-06-16

### Fixed
- Suppressions with `tool` and/or `rule-id` are now applied. Previously only `id`
  (path substring) and `fingerprint` matchers worked; tool+rule-id entries
  parsed from `muninn.yml` but silently no-op'd.

## [0.3.1] - 2026-06-16

### Fixed
- Poutine v1.x JSON parsing: findings from poutine 1.1.6+ (`rule_id`, `meta`,
  `rules`, `blobshas`) now populate title, rule, and file in PR comments instead
  of empty shells (`File: :0`, `Rule: ``) (#41).
- Actionlint PR comments: fall back to `kind` (e.g. `expression`) when
  `rule.name` is absent; omit empty Rule lines.
- Poutine injection findings: render `injection_sources` as formatted
  **Sources** instead of plain `meta.details` text.

### Changed
- PR comment layout: shared field helpers; non-dependency findings follow
  File → Rule → optional extras → description; single-scanner dependency
  findings use **File** instead of a redundant **Source** line.

## [0.3.0] - 2026-06-16

### Added
- Cross-scanner deduplication by advisory id: findings that report the same
  CVE/GHSA for the same package from different scanners (e.g. OSV-Scanner from a
  lockfile and Trivy from a container layer) are now collapsed into a single
  finding. The contributing scanners are recorded in a new `detected_by` field
  (surfaced in the JSON report, the PR comment's "Detected by" line, and a
  `detectedBy` SARIF result property). A CVE is preferred over GHSA so the same
  vulnerability converges on one id across scanners (#27).
- Richer dependency finding rendering: aggregated dependency findings now appear
  under a neutral `[dependency]` heading (instead of a single scanner's name)
  with `Package`, `Advisory` (including the shared CVE), `Detected by`, and a
  `Sources` list showing where each scanner observed it. A new `sources` field on
  the finding (per-scanner `tool` + `file`) backs the JSON report (#27).

### Fixed
- PR comment rendering: scanner descriptions are flattened to a single line and
  their Markdown (code fences, headings) neutralized, so an unbalanced ``` fence
  can no longer swallow later findings and the footer into a code block.

## [0.2.0] - 2026-06-15

Supply-chain hardening for the scanner image and signed, verifiable releases
(closes #30).

### Added
- Pinned every bundled binary scanner to an exact version with SHA256 checksum
  verification in the Docker image — gitleaks, zizmor, actionlint, poutine,
  osv-scanner, trivy (#31)
- Hash-locked the pip-installed scanners (semgrep, checkov, zizmor) via a fully
  pinned, multi-arch `requirements-scanners.txt` installed with
  `pip --require-hashes` (#33)
- Renovate configuration to auto-PR scanner version bumps, with a CI job that
  refreshes the pinned checksums (#32)
- Keyless (OIDC) cosign signing of the published container image and of the
  release binary checksums (Sigstore bundle `checksums.txt.sigstore.json`) (#34)
- SBOM (SPDX) attached to every release and as an image attestation (#34)
- Max-mode SLSA build provenance attestation on the container image (#34)
- "Verifying releases" instructions in the README (#34)

### Changed
- Pinned checkov to 3.2.531 (from 3.3.1) so its dependency tree resolves the
  patched aiohttp 3.14.1 and drops the unfixable python-ecdsa Minerva
  dependency that checkov 3.3.x introduced. Revisit when a newer checkov lifts
  its `aiohttp<3.14` cap (#33)

## [0.1.0] - 2026-06-14

### Added
- 8 security scanners: gitleaks, zizmor, actionlint, poutine,
  semgrep, osv-scanner, trivy, checkov
- Unified Finding schema with fingerprinting
- Three output formats: SARIF 2.1.0, JSON, GitHub PR comment
- GitHub Action with outputs
- Config-driven scanner behavior via muninn.yml
- Suppression management with expiry dates
- 90%+ test coverage enforced in CI
- Integration tests with real scanner binaries
- Self-scan: Muninn scans itself on every PR

Built by Skald Lab — skaldlab.dev
