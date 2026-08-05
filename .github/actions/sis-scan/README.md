# `sis-scan` — SIS scanning GitHub Action (draft, Stage 1)

Downloads a pinned, checksum-verified SIS release binary, scans a **single file**, publishes SARIF to the
GitHub Security tab and the authoritative JSON report as a build artifact, and optionally gates the job on
the verdict.

This is the **item-5/6** deliverable of `design/20260713-github-action-viability.md` (§4.5–§4.7). It is a
composite action (download-and-run) — faster cold-start than a container action, cross-arch via the
released binaries, nothing to publish to a registry.

> **Status: Linux x86_64, single-file.** One scan emits SARIF + JSON + the gate via `--emit KIND=PATH`
> (requires a pinned SIS **≥ v0.6.5**). Remaining limitations (Linux-only, single-file) are documented
> below and are roadmap follow-ups, not oversights.

## Usage

```yaml
permissions:
  contents: read
  security-events: write        # required for the SARIF upload to the Security tab

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: sis
        uses: michiel/sis/.github/actions/sis-scan@<ref>   # path pending the item-8 extraction decision
        with:
          path: path/to/suspect-file.pdf
          version: v0.6.6          # a real release tag on the mirror (>= v0.6.5) — never 'latest'
          profile: strict-gateway
          fail-on: malicious       # fail the job if the verdict reaches this threshold
      - run: echo "verdict=${{ steps.sis.outputs.verdict }} sha=${{ steps.sis.outputs.asset-sha256 }}"
```

## Inputs

| input | default | notes |
|---|---|---|
| `path` | — (required) | **A single file.** Directories are rejected (see limitations). |
| `version` | — (required) | SIS release tag on the mirror. Deterministic — do not use `latest`. |
| `mirror-repo` | `payloadglass/sis-release` | Public release mirror to download the binary + `SHA256SUMS` from. |
| `profile` | `""` | `strict-gateway` \| `analyst-deep` \| `low-noise-triage` \| `ai-ingestion`. |
| `deep` | `false` | Enable deep analysis. |
| `fail-on` | `none` | `none` \| `suspicious` \| `anomalous` \| `malicious`. A tripped gate exits `1`. |
| `fail-on-axis` | `none` | `none` \| `ingest-unsafe` — the AI-ingestion axis gate, orthogonal to `fail-on`. |
| `upload-sarif` | `true` | Upload SARIF to code scanning. Degrades gracefully if the token lacks `security-events: write`. |
| `upload-json` | `true` | Upload the authoritative JSON report as an artifact (`sis-report`). |
| `sarif-category` | `sis-scan` | Category for the code-scanning upload (SARIF `automationDetails`). |
| `checksum-policy` | `enforce` | `enforce` aborts (exit `4`) on a checksum/attestation failure; `warn` continues. |
| `verify-attestation` | `false` | Also run `gh attestation verify` (Sigstore build provenance). |
| `github-token` | `${{ github.token }}` | Token for SARIF upload / attestation. |

## Outputs

| output | notes |
|---|---|
| `verdict` | `clean` \| `suspicious` \| `anomalous` \| `malicious` \| `unknown` |
| `exit-code` | SIS exit: `0` clean, `1` gate tripped, `2` usage, `3` scanner failure, `4` action setup |
| `findings-count` | number of findings |
| `sarif-path` / `json-path` | on-runner paths to the emitted reports |
| `sis-version` | the resolved release tag |
| `asset-sha256` | SHA-256 of the downloaded archive — the exact pinned artifact digest |

## Exit-code model (§2.1)

`0` clean · `1` verdict gate tripped · `2` usage error · `3` scanner failure · `4` action
setup/download/checksum. Uploads always run first; the action then exits `0`/`1` for normal outcomes and
`≥2` for real failures. A tripped gate (`1`) is a *finding*, not a malfunction — SARIF and JSON are still
published.

## Supply chain

The binary is verified against `SHA256SUMS` from the same release (item 1) before use, and the resolved
digest is exposed as `asset-sha256`. Set `verify-attestation: true` to additionally prove Sigstore build
provenance (`gh attestation verify … --repo <mirror>`).

## PR / fork safety

- Do **not** use `pull_request_target`; a scan needs no secrets.
- Runs from forked PRs do not get `security-events: write`; the SARIF upload degrades gracefully
  (`continue-on-error`) and the JSON artifact is still produced.

## SARIF is best-effort; JSON is authoritative (§2.5)

SARIF is the GitHub-UI projection. The **JSON report is the authoritative evidence**. Nested / binary /
document findings may surface as logical (not line-anchored) locations. Consumers that need the full
verdict and finding set should read the `sis-report` JSON artifact, not the Security tab.

## Known limitations (roadmap follow-ups)

1. **Single file only.** Batch/directory scans reject `--fail-on` (exit `2`) and SARIF emission (exit `3`),
   so a repo-wide `path: "."` mode needs a batch aggregate gate + batch SARIF schema (design §4.2). Until
   then, point `path` at one file; the action rejects a directory with a clear message.
2. **Requires SIS ≥ v0.6.5.** The single-pass flow uses `--emit KIND=PATH` (sis-vt1dd.5). Against an older
   pinned `version`, use the hidden `--json-out`/`--sarif-out` aliases instead (still supported), or bump
   the pin. Do not pin below the release that first shipped `--emit`.
3. **Linux x86_64 only (Stage 1).** Windows/macOS binaries already ship from `release-cli.yml`; adding them
   here is roadmap item 7 (additive).
