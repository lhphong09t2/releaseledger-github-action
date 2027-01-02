# RevClamp ReleaseLedger CI Gate (GitHub Action)

Zero-egress GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for generating deterministic **SOC 2 CC8.1 / ISO 27001 A.8.32** release attestations, streaming SHA-256 artifact manifests, Jira/change ticket traceability reports, and PR approval CI gates.

- **Streaming Bounded Artifact Hashing (Zero OOM):** Streams release packages into SHA-256 via `fs.openSync(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` + `fs.createReadStream` with fail-closed per-file byte limits (`256 MiB` default), rejecting escaping symlinks, reporting skipped symlinks and non-regular entries explicitly (`skippedEntries` + `::warning::` annotations), and producing deterministic POSIX-sorted manifests.
- **Canonical Sorted-Key JSON Manifest:** Recursively sorts all keys so identical release trees always produce byte-identical `release-attestation.json` files and identical top-level `manifest_sha256` digests.
- **Pre-Serialization Zero-Echo Secret Scrubbing & BiDi Protection:** Linear-time secret redactor and registered env/file secret scrubbing run BEFORE JSON canonicalization, SHA-256 hashing, Ed25519 signing, and workflow escaping, and strip Unicode BiDi control characters across manifests, Markdown packs, Job Summaries, PR comments, SARIF, and terminal logs (with zero false positives on plain English prose like `"Basic authentication is disabled"`, `"Bearer OAuth2.0"`, `"Basic Base64Url"`, `"Password: Required"`, or `"design-tokens: PAY-420"`).
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto`.

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Single-artifact or `<= 25`-artifact streaming SHA-256 attestation, canonical `release-attestation.json`, Markdown pack, SARIF v2.1.0, Jira key extraction, CC8.1 policy rules (`RL-001..RL-006`), and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAMP_LICENSE_KEY`, legacy `REVCLAVE_LICENSE_KEY`, or `license-file`), `0` bytes outbound license telemetry, up to `2,500` artifacts, org Ed25519 manifest signing (PEM or OKP JWK), and audited org policy waivers |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic`, `0` bytes outbound license telemetry, up to `5,000` artifacts per release, self-hosted VPC runner support |

> **Offline `.lic` Activation & Plan Note:** GitHub Action Pro offline mode strictly requires an air-gapped **Team Annual (`$399/yr`, up to `2,500` files)** or **Enterprise Annual (`$999/yr`, up to `5,000` files)** offline Ed25519 `.lic` JSON file. Team Monthly (`$39/mo`) 7-day Polar cache leases are **CLI-only** and do not unlock GitHub Action Pro offline mode. If you received a raw Polar license key after purchasing Team Annual or Enterprise Annual, activate it into an offline Ed25519 `.lic` JSON file first using `releaseledger-pro license activate`, then store the resulting `.lic` JSON in the `REVCLAMP_LICENSE_KEY` (or legacy `REVCLAVE_LICENSE_KEY`) GitHub Secret. See pricing, offline activation docs, and CLI verification at [releaseledger-cli.revclamp.com](https://releaseledger-cli.revclamp.com/) ([pricing](https://releaseledger-cli.revclamp.com/#pricing)).

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` runs in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAMP_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, or an org Ed25519 signing key). Always use `on: pull_request` or `on: push` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

## Workflow Examples

### 1. Free MIT SOC 2 CC8.1 Release Attestation Gate (`$0`, Zero Egress)

```yaml
name: SOC 2 CC8.1 Release Attestation
on:
  push:
    tags:
      - 'v*'

permissions:
  contents: read

jobs:
  attest-release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Generate canonical SHA-256 release attestation
        id: attest
        uses: lhphong09t2/releaseledger-github-action@v1
        with:
          artifacts-path: ./dist
          release-version: ${{ github.ref_name }}
          commit-sha: ${{ github.sha }}
          environment: production
          manifest-out: ./attestation/release-attestation.json
          markdown-out: ./attestation/release-attestation.md

      - name: Print canonical manifest SHA-256
        run: echo "Manifest SHA-256 ${{ steps.attest.outputs.manifest-sha256 }}"
```

### 2. Ticket Traceability + Independent Approval + SARIF Upload

```yaml
name: ReleaseLedger Compliance Gate (SARIF)
on:
  pull_request:

permissions:
  contents: read
  pull-requests: read
  security-events: write

jobs:
  cc81-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Verify Jira ticket links, approval, and artifact checksums
        uses: lhphong09t2/releaseledger-github-action@v1
        with:
          artifacts-path: ./build/artifacts
          commits-file: ./release-meta/commits.json
          fetch-pr-metadata: 'true'
          github-token: ${{ secrets.GITHUB_TOKEN }}
          require-ticket-link: 'true'
          require-approval: 'true'
          sarif-file: releaseledger.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: releaseledger.sarif
          category: revclamp-releaseledger-cc81
```

### 3. Air-Gapped / Pro Fleet + Org Ed25519 Attestation Signing (`REVCLAMP_LICENSE_KEY`)

```yaml
name: ReleaseLedger Pro Signed Attestation
on:
  push:
    tags:
      - 'v*'

permissions:
  contents: read

jobs:
  signed-attestation:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build signed canonical release attestation
        env:
          REVCLAMP_LICENSE_KEY: ${{ secrets.REVCLAMP_LICENSE_KEY }}
        uses: lhphong09t2/releaseledger-github-action@v1
        with:
          artifacts-path: ./release-bundle
          baseline-manifest: ./security/baseline-attestation.json
          policy-file: ./.github/releaseledger-policy.json
          signing-key-file: ${{ runner.temp }}/org-attestation-ed25519.pem
          manifest-out: ./attestation/signed-release-attestation.json
```

Legacy secret names `REVCLAVE_LICENSE_KEY` and `RELEASELEDGER_LICENSE_JSON` remain supported and are masked immediately alongside `REVCLAMP_LICENSE_KEY`.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `artifacts-path` | Yes | `(empty)` | Release artifact file or directory to hash with streaming SHA-256 (`<= 25` Free; `<= 2,500` Team Annual; `<= 5,000` Enterprise Annual). |
| `glob` | No | `(empty)` | Optional comma-separated linear glob filter for artifact discovery (for example `**/*.tar.gz,**/*.whl`). |
| `max-files` | No | `(empty)` | Maximum artifact files hashed (`1..5000`). Defaults to `25` in Free tier, `2500` for Team Pro, and `5000` for Enterprise Pro. |
| `max-artifact-bytes` | No | `'268435456'` | Per-artifact streaming byte cap in bytes (default `268435456` = 256 MiB, fail-closed). |
| `release-version` | No | `(empty)` | Release version or tag (for example `v2.14.0`; falls back to `GITHUB_REF_NAME` when available). |
| `commit-sha` | No | `(empty)` | Release commit SHA (defaults to `GITHUB_SHA`). |
| `environment` | No | `'production'` | Target deployment environment label (for example `production` or `staging`). |
| `commits-file` | No | `(empty)` | Optional JSON file containing commits `[{ sha, message, author }]` or `{ commits, pullRequest }`. |
| `pr-metadata-file` | No | `(empty)` | Optional JSON file containing PR metadata `{ number, title, body, author, approvers }`. |
| `baseline-manifest` | No | `(empty)` | Optional prior canonical `release-attestation.json` to verify artifact SHA-256 integrity (`RL-006`, detects drifted, missing, and unexpected extra artifacts). |
| `require-ticket-link` | No | `'false'` | Enforce Jira/ticket key linkage on release commits (`RL-003`, `true` or `false`). |
| `require-approval` | No | `'false'` | Enforce fresh independent non-author PR reviewer approval with zero unresolved `CHANGES_REQUESTED` reviews (`RL-004`, `true` or `false`). |
| `fail-on-policy` | No | `'true'` | Exit non-zero when SOC 2 CC8.1 policy gate violations occur (`true` or `false`). |
| `manifest-out` | No | `(empty)` | Optional output path for canonical sorted-key `release-attestation.json`. |
| `markdown-out` | No | `(empty)` | Optional output path for zero-echo Markdown release attestation pack. |
| `sarif-file` | No | `(empty)` | Optional output path for zero-echo SARIF v2.1.0 report (GitHub Code Scanning). |
| `policy-file` | No | `(empty)` | Optional Pro org waiver/policy JSON file (requires Team Annual or Enterprise Annual offline `.lic`). |
| `signing-key-file` | No | `(empty)` | Optional Pro org Ed25519 private key file (PKCS#8 PEM or OKP Ed25519 JWK JSON) to sign canonical manifest (requires Pro offline `.lic`; never logged). |
| `write-summary` | No | `'true'` | Write HTML-escaped zero-echo attestation summary to `GITHUB_STEP_SUMMARY` (`<= 1 MiB` cap). |
| `license-key` | No | `(empty)` | Optional air-gapped offline Ed25519 `.lic` JSON secret for Team Annual (`$399/yr`) or Enterprise Annual (`$999/yr`); alternative to `REVCLAMP_LICENSE_KEY` / `REVCLAVE_LICENSE_KEY` / `RELEASELEDGER_LICENSE_JSON`. |
| `license-file` | No | `(empty)` | Optional path to offline Ed25519 `.lic` file inside `GITHUB_WORKSPACE` or `RUNNER_TEMP` (Team Annual or Enterprise Annual only). |
| `fetch-pr-metadata` | No | `'false'` | Opt-in GitHub API fetch of PR metadata and reviews. Default `'false'` guarantees 0 bytes outbound network egress. |
| `post-pr-comment` | No | `'false'` | Opt-in sticky zero-echo PR attestation comment (`<= 64 KiB`). Default `'false'` guarantees 0 bytes outbound network egress. |
| `github-token` | No | `(empty)` | GitHub token used ONLY when `fetch-pr-metadata` or `post-pr-comment` is `'true'` (masked immediately via `::add-mask::`). |

## Outputs

| Output | Description |
|---|---|
| `passed` | `'true'` when zero blocking SOC 2 CC8.1 policy gate violations occurred; otherwise `'false'`. |
| `exit-code` | Deterministic gate exit code: `'0'` (PASS, or advisory mode when `fail-on-policy: 'false'`), `'1'` (POLICY VIOLATION), or `'2'` (SECURITY/INPUT/LICENSE ERROR). |
| `tier` | Active execution tier (`free`, `team`, or `enterprise`). |
| `release-version` | Resolved release version string. |
| `commit-sha` | Resolved release commit SHA. |
| `artifact-count` | Number of release artifacts hashed. |
| `manifest-sha256` | Deterministic 64-hex SHA-256 digest of the canonical sorted-key release attestation manifest. |
| `ticket-count` | Number of unique Jira/change ticket keys extracted. |
| `tickets` | Comma-separated sorted list of extracted Jira/change ticket keys. |
| `violation-count` | Number of blocking SOC 2 CC8.1 policy violations. |
| `manifest-out` | Written canonical JSON manifest path, if requested. |
| `markdown-out` | Written Markdown attestation pack path, if requested. |
| `sarif-file` | Written SARIF v2.1.0 file path, if requested. |

## Pro `policy-file` Schema & Waiver Audit Trail

When running with a valid Team Annual or Enterprise Annual offline `.lic`, `policy-file` accepts a strict JSON object with the following optional fields (unknown top-level keys, unknown rule IDs, and non-waivable rules fail closed with exit code `2`):

```json
{
  "waivedRules": ["RL-006"],
  "owner": "release-eng@example.com",
  "reason": "Intentional baseline refresh for v2.15.0",
  "expiresAt": "2027-06-01T00:00:00Z",
  "waivers": [
    {
      "ruleId": "RL-004",
      "owner": "sec-lead@example.com",
      "reason": "Emergency break-glass release approved in INC-902",
      "expiresAt": "2027-02-01T00:00:00Z"
    }
  ]
}
```

- **Waivable Rules:** `RL-001`, `RL-002`, `RL-003`, `RL-004`, `RL-006`.
- **Non-Waivable Rules:** `RL-005` (secret detection/scrubbing) and `RL-007` (Pro licensing gate) can never be waived.
- **Expiry Enforcement:** Any waiver whose ISO-8601 `expiresAt` timestamp is at or before the evaluation clock is ignored, recorded under `expiredWaivers` in `release-attestation.json`, and surfaced as a `::warning::` notice.
- **Audit Trail:** Applied waivers are recorded explicitly in `release-attestation.json` (`waivedCount`, `waivedRuleIds`, `waiversApplied`, `expiredWaivers`) and rendered in Markdown packs, `GITHUB_STEP_SUMMARY`, PR comments, and terminal output.

## Policy Rules & Exit Codes

| Rule | Control | Description |
|---|---|---|
| `RL-001` | SOC 2 CC8.1 / CC7.2 | Missing release artifacts |
| `RL-002` | SOC 2 CC8.1 | Missing release version or valid commit SHA |
| `RL-003` | SOC 2 CC8.1 / ISO A.8.32 | Unlinked commits missing a valid Jira/ticket key (`require-ticket-link: 'true'`; filters common technical standards like `SHA-256`, `UTF-8`, `ISO-27001`, `TLS-1.3`) |
| `RL-004` | SOC 2 CC8.1 / SoD | Missing fresh independent non-author PR reviewer approval on current head commit, or unresolved `CHANGES_REQUESTED` review (`require-approval: 'true'`) |
| `RL-005` | SOC 2 CC6.1 | Secret detected and scrubbed in release metadata (non-waivable) |
| `RL-006` | SOC 2 CC7.2 | Artifact SHA-256 drift, missing baseline artifact, or unexpected extra artifact vs `baseline-manifest` |
| `RL-007` | Licensing Gate | Pro-only org signing or policy waiver requested without valid Pro offline `.lic` (non-waivable) |

Exit codes: `0` = PASS (or advisory mode when `fail-on-policy: 'false'`, where `passed` may be `false`), `1` = Policy violation (`fail-on-policy: 'true'`), `2` = Security/input/license/cap error.

## Local Verification

```bash
npm test
```

## Live Companions & Release Ecosystem

- **ReleaseLedger CLI Pro Trust Center & Pricing:** [releaseledger-cli.revclamp.com](https://releaseledger-cli.revclamp.com/) ([pricing](https://releaseledger-cli.revclamp.com/#pricing))
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **RevClamp AuditPack: Excel & PDF Export for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063/revclamp-auditpack-excel-pdf-export-for-jira)
- **CordonKey for Jira & Confluence (Live on Atlassian Marketplace):** [Jira `686752692`](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira) | [Confluence `469451228`](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **JetBrains IDE Plugins:** [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) | [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661)
- **RevClamp ReleaseLedger for Jira:** Currently pending Atlassian Marketplace review (not yet publicly listed).

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
