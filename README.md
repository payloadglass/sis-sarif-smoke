# sis-sarif-smoke

A live conformance harness that proves SIS's SARIF output is not just *accepted* by GitHub code scanning but
**parsed** by it — the `upload-sarif` round-trip.

A local JSON-schema check cannot prove this. Only GitHub's own ingester can confirm that the fields SIS emits
for code scanning (`partialFingerprints.sisStableId`, `security-severity`, `automationDetails.id`,
`logicalLocations`, and the artifact-level location fallback) survive ingestion. This repo asks GitHub, on
every push.

## What the workflow does

On every push to `main` (and on demand), [`sarif-smoke`](.github/workflows/sarif-smoke.yml) runs one job per
fixture:

1. installs the `sis` binary from the public mirror `payloadglass/sis-release`,
2. scans a **benign, synthetic** fixture (committed under `fixtures/`) to SARIF,
3. preflight-asserts the GitHub-readiness fields are present in the SARIF locally (fast fail),
4. uploads the SARIF via `github/codeql-action/upload-sarif`,
5. polls `GET /repos/{owner}/{repo}/code-scanning/sarifs/{id}` and **fails unless
   `processing_status == "complete"` with an empty `errors[]`** — i.e. GitHub confirms it parsed every result.

Step 5 is the point of the repo. Steps 1–3 are guard rails.

## The fixtures are synthetic and inert

**No live malware.** Every fixture is hand-built to be *structurally* interesting — an OpenAction, an external
OOXML relationship, obfuscation-shaped JS, a fake PE header — so SIS produces findings, while executing
nothing and carrying no payload. `fixtures/eicar.txt` is the standard EICAR anti-malware **test** string,
designed to be safe to publish; some endpoint AV may still flag it on checkout, which is expected and harmless.

Everything under `fixtures/` is regenerable, so reviewers can rebuild it and see for themselves:

```sh
sh scripts/make-fixtures.sh
```

The fixtures are marked `linguist-vendored` / `linguist-generated` (see `.gitattributes`) so GitHub does not
language-analyse them or count them in repo language stats.

Each fixture exists to exercise a specific SARIF location path, plus breadth of format coverage:

| fixture | scan flags | exercises |
|---|---|---|
| `openaction.pdf` | – | **region locations** across severities 0.0/1.0/4.0/7.0; `automationDetails.id` |
| `external_link.docx` | `--deep` | **`logicalLocations`** — the nested-asset-graph path (finding on an inner node) |
| `sample.bin` | – | **artifact-level location fallback** (`pe:parsed` carries no byte region) |
| `page.html` | `--deep` | HTML/JS findings |
| `script.js` | `--deep` | `js:js_obfuscation_deep` |
| `eicar.txt` | – | text-channel finding |

`sis scan` sets `artifactLocation.uri` to the path it was given, so each fixture is scanned at its
repo-relative path and GitHub anchors the resulting alerts to the committed files.

## How to run it

- Push to `main`, or
- **Actions → `sarif-smoke` → Run workflow**, optionally pinning `sis_version` (a release tag on the mirror;
  blank = latest non-draft release).

## Where to read the result

- The **"Verify GitHub accepted & parsed the SARIF"** step of each job. Green across all six fixtures is the
  deliverable. If GitHub rejects a field, that step prints the `errors[]` array — that is GitHub telling us
  exactly which SARIF field it rejected.
- The repo's **Security → Code scanning** tab, where alerts are grouped by the `sis-<fixture>` categories.

## Version caveat

The GitHub-readiness SARIF fields are recent and may not yet be in a tagged release on the mirror. Until a
release containing them is published to `payloadglass/sis-release`, **the preflight step (and possibly the
parse) will fail** because the installed binary predates the change. Options:

- publish a release containing the change to the mirror, then run with the default `sis_version`; or
- `workflow_dispatch` with `sis_version` pinned to the first tag that includes it.

The preflight is deliberately not weakened to hide this: a red run here is the correct signal that the
released binary is not yet SARIF-ready for code scanning.

## Repo settings this depends on

- **Settings → Code security → Code scanning: enabled.** Required for `upload-sarif` and the
  `code-scanning/sarifs/{id}` status endpoint. Free on public repos — no GitHub Advanced Security purchase.
  CodeQL "default setup" is deliberately **off**: all we need is the ability to accept third-party SARIF.
- **Dependabot alerts / security updates: off.** There are no real dependencies here; `.github/dependabot.yml`
  registers only the `github-actions` ecosystem, to keep the workflow's own actions patched.

`pull_request` runs from forks do not get `security-events: write`, so the round-trip is only meaningful on
push to `main`, `workflow_dispatch`, and same-repo PRs.
