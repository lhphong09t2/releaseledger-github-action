# Security Policy - RevClamp ReleaseLedger CI Gate

## Mandatory Workflow Hardening: Avoid `pull_request_target`

Never run `lhphong09t2/releaseledger-github-action` under `on: pull_request_target` when checking out untrusted fork code (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` or `head.ref`):

1. `pull_request_target` executes with base-repository write privileges and access to repository secrets (including `REVCLAMP_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `GITHUB_TOKEN`, or org Ed25519 signing keys).
2. An untrusted fork PR could alter repository files or symlinks in an attempt to exfiltrate secrets or forge release attestations.
3. Always use `on: pull_request` or protected tag `on: push` workflows with least-privilege permissions:

```yaml
permissions:
  contents: read
  security-events: write
```

If you require sticky PR comments on fork PRs, use GitHub's two-workflow `workflow_run` artifact pattern instead of `pull_request_target` with fork checkout.

## Built-In Runtime Security Controls

- **Streaming Bounded Artifact Hashing (O_NOFOLLOW | O_NONBLOCK):** Streams release files into SHA-256 with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstatSync` regular-file verification and strict per-file byte limits (`256 MiB` default), preventing symlink traversal and memory exhaustion while recording skipped symlinks and non-regular entries explicitly in `skippedEntries` and bounded `::warning::` annotations.
- **Zero Shell Execution & Zero Dependencies:** Pure `node20` ESM entrypoint (`dist/index.mjs`); zero `bash`, zero `child_process`, zero external npm dependencies (`dependencies: {}`).
- **Zero Outbound Network Egress by Default:** `fetch-pr-metadata` and `post-pr-comment` default to `'false'`. Offline Ed25519 `.lic` verification runs locally via `node:crypto` against a pinned 44-byte Ed25519 SPKI DER public key (environment-variable public-key overrides are permanently disabled).
- **Strict Runner & Workspace Containment:** Canonicalizes allowed roots via `fs.realpathSync` and omits shared `os.tmpdir()` whenever `GITHUB_WORKSPACE` or `RUNNER_TEMP` is configured. Walks every path segment with `fs.lstatSync`, blocking escaping symlinks on reads (`artifacts-path`, `commits-file`, `pr-metadata-file`, `baseline-manifest`, `policy-file`, `license-file`, `signing-key-file`), reading text/JSON/key files via `lstatSync` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + finite non-negative size + bounded `readSync` loop with UTF-16/32 BOM, full-buffer NUL, and strict UTF-8 checks (sanitized `ELOOP` refusal), refusing ANY symlink (including dangling leaf symlinks) on output writes (`manifest-out`, `markdown-out`, `sarif-file`), and opening output/summary/env files with `O_NOFOLLOW | O_NONBLOCK`.
- **Immediate Secret Masking & Pre-Serialization Zero-Echo Scrubbing:** Emits `::add-mask::` (rejecting control chars and `\u2028`/`\u2029`) for real GitHub runner hyphenated env vars (`INPUT_LICENSE-KEY`, `INPUT_GITHUB-TOKEN`) and aliases (`INPUT_LICENSE_KEY`, `REVCLAMP_LICENSE_KEY`, `REVCLAVE_LICENSE_KEY`, `RELEASELEDGER_LICENSE_JSON`, `INPUT_GITHUB_TOKEN`, `GITHUB_TOKEN`, contained `license-file` & `signing-key-file`) before processing. Structured `.lic` and JWK JSON secrets mask full/compact JSON, `signature`, `licenseId`, and private key scalar fields (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`). Registered env/file secrets and linear `O(n)` redactor matches are scrubbed recursively across all untrusted string leaves BEFORE canonical JSON serialization, `manifest_sha256` hashing, Ed25519 signing, SARIF formatting, workflow command escaping (`%` -> `%25`), HTML/Markdown escaping, and final UTF-8 truncation (`<= 1 MiB` summary, `<= 64 KiB` PR comment), with syntax-safe JSON-escaped defense-in-depth scrubbing preserving signed digest integrity.
- **SSRF & Redirect Hardening (Opt-In GitHub API Only):** Rejects `.` and `..` repository segments in `GITHUB_REPOSITORY`, rejects raw `..` and `%2e%2e` path segments before `new URL()`, enforces `https:` with zero credentials/query/fragments, blocks loopback/private/link-local/metadata IPv4 & IPv6 plus NAT64 (`64:ff9b:`) and IPv4-mapped/translated IPv6 (`::ffff:`, `0:0:0:0:0:ffff:`), enforces `redirect: 'error'`, catches non-JSON/malformed PR and review payloads fail-closed, and paginates reviews/comments across bounded `1..10` same-origin `Link: rel="next"` pages.
- **Prototype Pollution, SoD Normalization, BiDi & Markup Injection Defenses:** Parses JSON inputs with bounded depth checks, `Object.create(null)` cloning, and dangerous-key filtering (`__proto__`, `constructor`, `prototype`); strips invisible Unicode and Unicode BiDi controls (`\u061C`, `\u200E`, `\u200F`, `\u202A-\u202E`, `\u2066-\u2069`) across manifests, Markdown packs, Job Summaries, PR comments, SARIF reports, workflow annotations, and terminal logs; enforces case-insensitive SoD, active `CHANGES_REQUESTED` blocking, and `commit_id` approval freshness on `RL-004`; validates SARIF URIs against percent-encoded traversal and `file://`; and normalizes `\u2028`/`\u2029` in Markdown. (This Action writes JSON, Markdown, and SARIF v2.1.0 outputs rather than CSV.)

## Reporting a Vulnerability

Report security issues privately to `security@apps.revclamp.com`. Do not attach private signing keys, production `.lic` signatures, or GitHub tokens to public issues.
