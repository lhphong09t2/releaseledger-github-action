# RevClamp ReleaseLedger CI Gate (GitHub Action)

Zero-egress GitHub Marketplace Action (`node20`, `0` external dependencies, `0` shell execution) for generating deterministic **SOC 2 CC8.1 / ISO 27001 A.8.32** release attestations, streaming SHA-256 artifact manifests, Jira/change ticket traceability reports, and PR approval CI gates.

- **Streaming Bounded Artifact Hashing (Zero OOM):** Streams release packages into SHA-256 via `fs.openSync(..., O_RDONLY | O_NOFOLLOW)` + `fs.createReadStream` with fail-closed per-file byte limits (`256 MiB` default), rejecting escaping symlinks and producing deterministic POSIX-sorted manifests.
- **Canonical Sorted-Key JSON Manifest:** Recursively sorts all keys so identical release trees always produce byte-identical `release-attestation.json` files and identical top-level `manifest_sha256` digests.
- **Zero-Echo Metadata Secret Redaction:** Linear-time secret redactor automatically scrubs exposed tokens, credentials, and private keys from commit titles, PR bodies, and paths before writing any output (with zero false positives on plain English prose like `"Basic authentication is disabled"` or `"Bearer authentication"`).
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`; offline Ed25519 `.lic` verification runs 100% locally via `node:crypto`.

## Free MIT Action & Offline Fleet Entitlements

| Tier | Licensing Mode & Scope |
|---|---|
| **Free Core Action** | `$0` (MIT) -- Single-artifact or `<= 25`-artifact streaming SHA-256 attestation, canonical `release-attestation.json`, Markdown pack, SARIF v2.1.0, Jira key extraction, CC8.1 policy rules (`RL-001..RL-006`), and HTML-escaped Job Summary |
| **Team Annual (Offline `.lic`)** | `$399/yr` -- Shared CLI Pro Team Annual air-gapped offline Ed25519 `.lic` inside this GitHub Action (`REVCLAVE_LICENSE_KEY` / `license-file`), `0` bytes outbound license telemetry, up to `2,500` artifacts, org Ed25519 manifest signing, and org policy waivers (`$39/mo` Team Monthly online cache leases do not unlock Action Pro offline mode) |
| **Enterprise Annual (Offline `.lic`)** | `$999/yr` -- Shared CLI Pro multi-repo org air-gapped Ed25519 `.lic`, `0` bytes outbound license telemetry, up to `5,000` artifacts per release, self-hosted VPC runner support |

Try the browser-local verifier at [tools.revclamp.com/release-attestation/](https://tools.revclamp.com/release-attestation/).

## Security Warning: Never Use `pull_request_target` With Fork Checkout

> **SECURITY WARNING:** Do **NOT** trigger this Action on `pull_request_target` while checking out an untrusted fork pull request head ref (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`). `pull_request_target` runs in the base repository context with elevated write tokens and access to repository secrets (such as `REVCLAVE_LICENSE_KEY` or an org Ed25519 signing key). Always use `on: pull_request` or `on: push` with least-privilege permissions (`contents: read`, `security-events: write`). See [`SECURITY.md`](./SECURITY.md) for the complete hardening guide.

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

### 3. Air-Gapped / Pro Fleet + Org Ed25519 Attestation Signing (`REVCLAVE_LICENSE_KEY`)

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
          REVCLAVE_LICENSE_KEY: ${{ secrets.REVCLAVE_LICENSE_KEY }}
        uses: lhphong09t2/releaseledger-github-action@v1
        with:
          artifacts-path: ./release-bundle
          baseline-manifest: ./security/baseline-attestation.json
          policy-file: ./.github/releaseledger-policy.json
          signing-key-file: ${{ runner.temp }}/org-attestation-ed25519.pem
          manifest-out: ./attestation/signed-release-attestation.json
```

## Policy Rules & Exit Codes

| Rule | Control | Description |
|---|---|---|
| `RL-001` | SOC 2 CC8.1 / CC7.2 | Missing release artifacts |
| `RL-002` | SOC 2 CC8.1 | Missing release version or valid commit SHA |
| `RL-003` | SOC 2 CC8.1 / ISO A.8.32 | Unlinked commits missing Jira/ticket key (`require-ticket-link: 'true'`) |
| `RL-004` | SOC 2 CC8.1 / SoD | Missing independent non-author PR reviewer approval (`require-approval: 'true'`) |
| `RL-005` | SOC 2 CC6.1 | Secret detected and scrubbed in release metadata |
| `RL-006` | SOC 2 CC7.2 | Artifact SHA-256 drift or missing artifact vs `baseline-manifest` |
| `RL-007` | Licensing Gate | Pro-only org signing or policy waiver requested without valid Pro offline `.lic` |

Exit codes: `0` = PASS (or advisory mode when `fail-on-policy: 'false'`, where `passed` may be `false`), `1` = Policy violation (`fail-on-policy: 'true'`), `2` = Security/input/license/cap error.

## Local Verification

```bash
npm test
```

## Live Companions & Release Ecosystem

- **Browser-Local Release Attestation Utility (Live):** [tools.revclamp.com/release-attestation/](https://tools.revclamp.com/release-attestation/)
- **RevClamp Free Browser-Local Security Tools:** [tools.revclamp.com](https://tools.revclamp.com/) ([`llms.txt`](https://tools.revclamp.com/llms.txt))
- **ReleaseLedger CLI Pro Trust Center:** [releaseledger-cli.revclamp.com](https://releaseledger-cli.revclamp.com/)
- **RevClamp AuditPack: Excel & PDF Export for Jira (Live on Atlassian Marketplace):** [marketplace.atlassian.com/apps/186366063](https://marketplace.atlassian.com/apps/186366063/revclamp-auditpack-excel-pdf-export-for-jira)
- **CordonKey for Jira & Confluence (Live on Atlassian Marketplace):** [Jira `686752692`](https://marketplace.atlassian.com/apps/686752692/cordonkey-pii-secret-scanner-for-jira) | [Confluence `469451228`](https://marketplace.atlassian.com/apps/469451228/cordonkey-pii-secret-scanner-for-confluence)
- **JetBrains IDE Plugins:** [RevClamp CertClave IDE](https://plugins.jetbrains.com/plugin/37672) | [RevClamp CordonKey IDE](https://plugins.jetbrains.com/plugin/37661)
- **RevClamp ReleaseLedger for Jira:** Currently pending Atlassian Marketplace review (not yet publicly listed).

## License

Standalone SPDX `MIT` License -- see [`LICENSE`](./LICENSE). Optional offline air-gapped Team/Enterprise `.lic` terms are documented separately in [`COMMERCIAL.md`](./COMMERCIAL.md).
