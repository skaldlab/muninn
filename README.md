# Muninn

[![CI](https://github.com/skaldlab/muninn/actions/workflows/ci.yml/badge.svg)](https://github.com/skaldlab/muninn/actions/workflows/ci.yml)
[![CodeQL](https://github.com/skaldlab/muninn/actions/workflows/codeql.yml/badge.svg)](https://github.com/skaldlab/muninn/actions/workflows/codeql.yml)
[![CodeRabbit](https://img.shields.io/badge/CodeRabbit-Reviews-FF570A?labelColor=171717)](https://coderabbit.ai)
[![Release](https://badgen.net/github/release/skaldlab/muninn)](https://github.com/skaldlab/muninn/releases)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Go Version](https://img.shields.io/badge/Go-1.27.1-blue?logo=go)](https://go.dev/)

**Muninn** is an all-in-one open-source security scanner for GitHub Actions, Bitbucket Cloud Pipelines, GitLab CI, and self-hosted CI, built by [Skald Lab](https://skaldlab.dev).

Named after Odin's raven of Memory from Norse mythology, Muninn remembers every vulnerability it has ever seen — and reports them all back in one unified format.

Muninn orchestrates best-in-class open-source scanners, normalizes their output into a single finding schema, and delivers results as CI PR comments, SARIF/Code Insights, and structured JSON.

---

## Quick Start

Add this to any GitHub Actions workflow:

```yaml
- name: Muninn Security Scan
  uses: skaldlab/muninn@v0.6.0
  with:
    token: ${{ secrets.GITHUB_TOKEN }}
    fail-on: high
```

Muninn runs the enabled scanners, posts a summary comment on your pull request, uploads SARIF to the GitHub Security tab, and fails the check when findings meet or exceed your `fail-on` threshold.

### Bitbucket Pipelines

On Bitbucket Cloud, use the same image as a `docker://` pipe (see [`examples/bitbucket-pipelines.yml`](examples/bitbucket-pipelines.yml)):

```yaml
- pipe: docker://ghcr.io/skaldlab/muninn:0.6.0
  variables:
    FAIL_ON: high
    OUTPUT_FORMATS: sarif,json,comment
    BITBUCKET_ACCESS_TOKEN: $BITBUCKET_ACCESS_TOKEN
```

Create a [Repository Access Token](https://support.atlassian.com/bitbucket-cloud/docs/create-a-repository-access-token/) with **Pull requests: Write** and **Repository: Read**, then store it as a secured repository variable named `BITBUCKET_ACCESS_TOKEN`.

On pull requests Muninn upserts a summary comment and uploads a [Code Insights](https://support.atlassian.com/bitbucket-cloud/docs/code-insights/) report (Bitbucket’s counterpart to GitHub’s SARIF Security tab). PR comments and Insights require a pull-request pipeline so `BITBUCKET_PR_ID` / `BITBUCKET_COMMIT` are set — branch-only pipelines skip those integrations.

GitHub Actions–oriented scanners (`zizmor`, `actionlint`, `poutine`) default to off on Bitbucket unless you set `enabled: true` for them in `muninn.yml`. **pipeline-check** (Bitbucket Pipelines YAML posture, `BB-*` rules) defaults to on in Bitbucket CI and off elsewhere; set `enabled: false` to disable.

### GitLab CI

On GitLab, run the same image in a job (see [`examples/.gitlab-ci.yml`](examples/.gitlab-ci.yml)):

```yaml
muninn:
  image: ghcr.io/skaldlab/muninn:0.6.0
  variables:
    FAIL_ON: high
    OUTPUT_FORMATS: sarif,json,comment
  script:
    - muninn --target "$CI_PROJECT_DIR"
  artifacts:
    when: always
    paths:
      - muninn.sarif
      - muninn.json
```

On merge-request pipelines Muninn upserts a summary note via the Notes API. Prefer a [project access token](https://docs.gitlab.com/ee/user/project/settings/project_access_tokens.html) with `api` scope as `GITLAB_TOKEN` when `CI_JOB_TOKEN` cannot post notes; branch-only pipelines skip commenting (`CI_MERGE_REQUEST_IID` is unset).

GitHub Actions–oriented scanners (`zizmor`, `actionlint`, `poutine`) default to off on GitLab unless you set `enabled: true` for them in `muninn.yml`. **pipeline-check** (GitLab CI YAML posture, `GL-*` rules) defaults to on in GitLab CI and off elsewhere; set `enabled: false` to disable.

---

## What Muninn Scans

| Scanner | What it finds | Upstream |
|---|---|---|
| **gitleaks** | Secrets, API keys, and credentials in source | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) |
| **zizmor** | CI/CD pipeline misconfigurations and injection risks | [woodruffw/zizmor](https://github.com/woodruffw/zizmor) |
| **actionlint** | GitHub Actions syntax errors and security anti-patterns | [rhysd/actionlint](https://github.com/rhysd/actionlint) |
| **poutine** | Supply chain risks in CI/CD (unpinned actions, risky patterns) | [boostsecurityio/poutine](https://github.com/boostsecurityio/poutine) |
| **pipeline-check** | Bitbucket (`BB-*`) and GitLab CI (`GL-*`) pipeline YAML posture | [dmartinochoa/pipeline-check](https://github.com/dmartinochoa/pipeline-check) |
| **semgrep** | Application SAST (injection, insecure patterns, secrets in code) | [semgrep.dev](https://semgrep.dev) |
| **osv-scanner** | Known CVEs in dependencies (Go, npm, pip, and more) | [google/osv-scanner](https://github.com/google/osv-scanner) |
| **trivy** | Container image and filesystem vulnerabilities | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) |
| **checkov** | Infrastructure-as-Code misconfigurations (Terraform, K8s, Docker) | [bridgecrewio/checkov](https://github.com/bridgecrewio/checkov) |
| **skillspector** | AI agent skill risks (prompt injection, exfiltration, MCP poisoning) | [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) |

### Cross-scanner deduplication

Running multiple dependency scanners means the same CVE can surface more than
once — OSV-Scanner flags it in a lockfile while Trivy flags it in a container
layer. Muninn collapses these into a single finding keyed on the advisory id
(a `CVE-…` is preferred over `GHSA-…` so the same vulnerability converges across
scanners) scoped to the affected package, so distinct packages sharing a CVE
stay separate.

Because an aggregated finding no longer belongs to one tool, dependency findings
render under a neutral `[dependency]` heading (rather than `[osv-scanner]`) with
structured detail, and the scanners are surfaced via attribution instead:

- **PR comment** — `Package`, `Advisory` (with the shared CVE in parentheses),
  `Detected by`, and a `Sources` list showing where each scanner saw it
  (e.g. `package-lock.json (osv-scanner)`, `node:18 (trivy)`).
- **JSON report** — `detected_by` (the scanner list) and `sources` (per-scanner
  `tool` + `file` pairs).
- **SARIF** — a `detectedBy` property on the result.

The severity summary counts these aggregated unique findings, not raw scanner
hits, because deduplication runs before any report is written.

---

## Configuration

Create a `muninn.yml` at the root of your repository to customize scanner behavior, severity thresholds, and suppressions.

```yaml
version: 1

# Minimum severity to fail the run.
# Options: critical | high | medium | low | info
fail-on: info

scanners:
  gitleaks:
    enabled: true

  zizmor:
    enabled: true

  actionlint:
    enabled: true

  poutine:
    enabled: true

  # Bitbucket Pipelines YAML (default off; auto-enabled on Bitbucket CI)
  pipeline-check:
    enabled: false

  semgrep:
    enabled: true
    rulesets:
      - p/security-audit
      - p/secrets
    exclude-paths:
      - tests/
      - fixtures/

  osv-scanner:
    enabled: true

  trivy:
    enabled: true
    # Optional: narrow what Trivy reports (default: all levels).
    # severity: [CRITICAL, HIGH]
    ignore-unfixed: true

  checkov:
    enabled: true
    skip-checks: []

  # AI agent skills (SKILL.md / .claude/skills / .agents/skills / .cursor/skills)
  skillspector:
    enabled: true

# Suppress specific findings. Every entry must include a reason.
suppressions:
  - id: fixtures/
    reason: "Intentional test fixtures, not real secrets or vulnerabilities"
    expires: ""

  - fingerprint: abc123def456
    reason: "Known false positive in generated code"
    expires: "2026-12-31T23:59:59Z"

  - tool: gitleaks
    rule-id: generic-api-key
    reason: "Test fixture file, not a real secret"
    expires: ""
```

### Top-level fields

| Field | Type | Default | Description |
|---|---|---|---|
| `version` | `int` | `1` | Config schema version. Must be `1`. |
| `fail-on` | `string` | `info` | Minimum severity that causes a non-zero exit code |

### Scanner fields

Each key under `scanners` matches a scanner name. All scanners support `enabled` (default `true`).

| Scanner | Additional fields | Description |
|---|---|---|
| `semgrep` | `rulesets`, `exclude-paths` | Semgrep rule packs and path prefixes to skip |
| `trivy` | `severity`, `ignore-unfixed` | Trivy severity filter (default: `UNKNOWN` through `CRITICAL`; omit to scan all levels) and whether to omit unfixed CVEs |
| `checkov` | `skip-checks` | Checkov check IDs to skip |

### Suppression fields

| Field | Description |
|---|---|
| `id` | Suppress findings whose file path contains this substring |
| `fingerprint` | Suppress a specific finding by its Muninn fingerprint |
| `tool` | Scanner name; with `rule-id`, both must match. Alone, suppresses all findings from that scanner |
| `rule-id` | Scanner-native rule identifier; with `tool`, both must match. Alone, suppresses that rule from any scanner |
| `reason` | **Required.** Human-readable justification |
| `expires` | Optional RFC 3339 UTC timestamp; omit for permanent suppressions |

### Action inputs

| Input | Default | Description |
|---|---|---|
| `token` | `${{ github.token }}` | GitHub token for PR comments and SARIF upload |
| `fail-on` | `info` | Minimum severity to exit non-zero |
| `config` | `muninn.yml` | Path to config file relative to repository root |
| `format` | `sarif,comment` | Comma-separated output formats: `sarif`, `json`, `comment` |
| `output` | `muninn.sarif` | SARIF output path override |
| `target` | `.` | Path to scan (repository root) |

### Action outputs

| Output | Description |
|---|---|
| `findings-count` | Total non-suppressed findings across all scanners |
| `critical-count` | Critical-severity finding count |
| `high-count` | High-severity finding count |
| `medium-count` | Medium-severity finding count |
| `low-count` | Low-severity finding count |
| `sarif-path` | Path to the generated SARIF report |
| `json-path` | Path to the generated JSON report |

---

## Why Muninn vs Snyk, GHAS, or Manual Tools?

| | Muninn | Snyk | GitHub Advanced Security | Manual tool chain |
|---|---|---|---|---|
| **License** | AGPL-3.0 (open source) | Proprietary SaaS | Proprietary (Enterprise or public repos) | Mixed |
| **Data leaves your repo** | No — runs on your runner | Yes — code uploaded to Snyk | Yes — processed by GitHub | Depends on tool |
| **CI/CD pipeline security** | Yes (zizmor, actionlint, poutine) | Limited | No | Requires assembly |
| **Supply chain / pipeline risks** | Yes (poutine) | Partial | No | Requires assembly |
| **Self-hostable** | Yes — Docker image or binary | No | No | Yes, with effort |
| **Unified findings** | Yes — one schema, one comment | Partial | Partial | No — N different formats |
| **Setup** | One `uses:` line | Account + integration | Org licensing | Install and wire each tool |

Muninn is not a replacement for every security program — it is a practical default for teams that want broad coverage without stitching together nine separate tools.

---

## CLI and Self-Hosted Usage

### Docker (recommended)

The official image bundles Muninn and all scanner binaries:

```bash
docker run --rm \
  -v "$(pwd):/github/workspace" \
  -w /github/workspace \
  ghcr.io/skaldlab/muninn:0.6.0 \
  --target . \
  --output json,sarif \
  --fail-on high
```

### Binary

Download a release binary from [GitHub Releases](https://github.com/skaldlab/muninn/releases) or install with Go:

```bash
go install github.com/skaldlab/muninn@v0.6.0
```

Scanner binaries (`gitleaks`, `semgrep`, `checkov`, and the rest) must be on `PATH`. The Docker image includes everything pre-installed.

### Verifying releases

Every release is signed with [cosign](https://github.com/sigstore/cosign) using keyless (OIDC) signing — there are no long-lived keys to trust. The container image also ships with an SBOM and a max-mode SLSA provenance attestation.

Verify the container image:

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/skaldlab/muninn/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/skaldlab/muninn:0.6.0
```

Verify release binaries via the signed checksums file (download `checksums.txt` and the Sigstore bundle `checksums.txt.sigstore.json` from the release):

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/skaldlab/muninn/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

# Then confirm the binary matches the verified checksums:
shasum -a 256 -c checksums.txt
```

Inspect the image's SBOM and SLSA provenance attestations (attached by BuildKit):

```bash
docker buildx imagetools inspect ghcr.io/skaldlab/muninn:0.6.0 \
  --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/skaldlab/muninn:0.6.0 \
  --format '{{ json .Provenance }}'
```

### CLI flags

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--config` | `CONFIG_PATH` | `muninn.yml` | Path to configuration file |
| `--target` | `SCAN_TARGET` | `.` | Repository root to scan |
| `--fail-on` | `FAIL_ON` | from config | Minimum severity to exit non-zero |
| `--output` | `OUTPUT_FORMATS` | `json` | Comma-separated formats: `json`, `sarif`, `comment` |
| `--version` | — | — | Print version and exit |

---

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for scanner development guidelines, test commands, and pull request conventions.

---

## License

Muninn is licensed under the [GNU Affero General Public License v3.0](LICENSE). You are free to use, modify, and distribute Muninn — including running it as a service — but modifications must remain open source under AGPL-3.0.

For commercial licensing or enterprise support, contact [hello@skaldlab.dev](mailto:hello@skaldlab.dev).

---

Built with 🐦‍⬛ by [Skald Lab](https://skaldlab.dev)
