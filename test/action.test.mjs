import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  buildSafeMarkdownReport,
  collectAllowedRoots,
  escapeHtmlMarkdown,
  formatGithubOutputs,
  runReleaseLedgerAction,
  validateGithubApiUrl,
} from '../lib/action_runner.mjs';
import { hashReleaseArtifacts, matchSimpleGlob, readBoundedUtf8FileSync, streamHashSingleFile } from '../lib/artifact_hasher.mjs';
import {
  OWASP_FORMULA_RE,
  buildReleaseAttestation,
  canonicalJsonStringify,
  canonicalizeObject,
  escapeCsvCell,
  escapeMarkdownCell,
  extractTicketKeys,
  formatSarif,
  formatTerminal,
  hasPathTraversalSegment,
  sanitizeSarifUri,
} from '../lib/attestation_engine.mjs';
import {
  DEFAULT_PUBLIC_KEY_SPKI_B64,
  fromBase64Url,
  parseStrictIsoUtcMs,
  signOfflineLicense,
  verifyOfflineLicense,
} from '../lib/license_engine.mjs';
import {
  isRealBasicCredential,
  isRealBearerCredential,
  redactReleaseText,
  safeJsonParse,
} from '../lib/secret_redactor.mjs';

function scanStandaloneSanitization(text) {
  const input = String(text ?? '');
  const patterns = [
    ['AWS_ACCESS_KEY', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GITHUB_TOKEN', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
    ['STRIPE_LIVE_KEY', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g],
    ['SLACK_TOKEN', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['PEM_PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g],
    ['LOCAL_WORKSTATION_PATH', /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|(?<=^|[\s"'=])~\/[A-Za-z0-9._/-]+)/g],
    [
      'INTERNAL_MONOREPO_PATH',
      new RegExp(
        '(?:\\.scratch/(?:dos' + 'siers|sand' + 'boxes)/|boun' + 'ties/' + 'veri' + 'fier\\.mjs)',
        'g'
      ),
    ],
    ['HIDDEN_UNICODE_OR_BIDI', /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g],
    [
      'DELIBERATION_TAG',
      new RegExp('\\[[A-Z]{1,2}\\]:|\\bR\\d+-P[0-2]-\\d+\\b|\\bDEL' + 'IB-T\\d+-\\d+\\b', 'g'),
    ],
  ];
  const hits = [];
  for (const [rule, re] of patterns) {
    let m;
    while ((m = re.exec(input)) !== null) {
      hits.push({ rule, len: m[0].length });
    }
  }
  return hits;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const entryPath = path.join(pkgDir, 'dist', 'index.mjs');

function stripAddMaskLines(stdout) {
  return stdout
    .split('\n')
    .filter((line) => !line.startsWith('::add-mask::'))
    .join('\n');
}

function buildFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'releaseledger-action-test-'));
  const workspaceDir = path.join(tmp, 'workspace');
  const distDir = path.join(workspaceDir, 'dist');
  const nestedDir = path.join(distDir, 'pkg');
  const runnerTempDir = path.join(tmp, 'runner_temp');
  fs.mkdirSync(workspaceDir);
  fs.mkdirSync(distDir);
  fs.mkdirSync(nestedDir);
  fs.mkdirSync(runnerTempDir);

  fs.writeFileSync(path.join(distDir, 'app-v2.14.0.tar.gz'), 'synthetic-release-tarball-payload-alpha\n');
  fs.writeFileSync(path.join(nestedDir, 'checksums.txt'), 'synthetic-nested-artifact-payload-beta\n');

  const commitsPath = path.join(workspaceDir, 'commits.json');
  fs.writeFileSync(
    commitsPath,
    JSON.stringify([
      { sha: 'abcdef1234567890abcdef1234567890abcdef12', message: 'REL-401: Add SAML SSO timeout enforcement', author: 'm.chen' },
      { sha: '1234567890abcdef1234567890abcdef12345678', message: 'REL-402: Basic authentication is disabled by default', author: 'm.chen' },
    ])
  );

  const prMetaPath = path.join(workspaceDir, 'pr.json');
  fs.writeFileSync(
    prMetaPath,
    JSON.stringify({
      number: 104,
      title: 'REL-401 REL-403 Release v2.14.0',
      body: 'Basic incompatibilities resolved; Bearer authentication guide updated.',
      author: 'm.chen',
      approvers: ['r.patel'],
    })
  );

  // Ephemeral Ed25519 license keypair + valid Team offline .lic
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const teamLic = signOfflineLicense(
    {
      licenseId: 'lic_rl_team_001',
      plan: 'team',
      org: 'Acme Release Engineering',
      seats: 25,
      issuedAt: '2026-12-01T00:00:00Z',
      expiresAt: '2027-12-11T00:00:00Z',
      graceDays: 14,
      keyId: 'rl-ed25519-test-v1',
    },
    privateKey
  );
  const licJson = JSON.stringify(teamLic, null, 2);

  // Ephemeral org attestation signing keypair (stored inside runnerTempDir)
  const orgSignKp = crypto.generateKeyPairSync('ed25519');
  const orgSignPrivPath = path.join(runnerTempDir, 'org-sign-ed25519.pem');
  fs.writeFileSync(orgSignPrivPath, orgSignKp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());

  return {
    tmp,
    workspaceDir,
    distDir,
    nestedDir,
    runnerTempDir,
    commitsPath,
    prMetaPath,
    publicKey,
    privateKey,
    teamLic,
    licJson,
    orgSignKp,
    orgSignPrivPath,
  };
}

test('Streaming SHA-256 hashing, deterministic canonical JSON manifest sorting, artifact byte cap, and Free <=25 vs Pro >25 caps', async () => {
  const fx = buildFixtures();
  try {
    const fixedNow = new Date('2026-12-25T14:00:00Z');
    const forbidNetwork = async () => {
      throw new Error('ZERO_EGRESS_VIOLATION');
    };

    // 1. Build two identical artifact trees written in opposite creation order -> byte-identical manifest & manifest_sha256!
    const treeA = path.join(fx.workspaceDir, 'tree_a');
    const treeB = path.join(fx.workspaceDir, 'tree_b');
    fs.mkdirSync(treeA);
    fs.mkdirSync(treeB);
    fs.writeFileSync(path.join(treeA, 'a.bin'), 'payload-alpha');
    fs.writeFileSync(path.join(treeA, 'z.bin'), 'payload-zeta');
    fs.writeFileSync(path.join(treeB, 'z.bin'), 'payload-zeta');
    fs.writeFileSync(path.join(treeB, 'a.bin'), 'payload-alpha');

    const resA = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'tree_a',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890abcdef1234567890abcdef12',
        'INPUT_COMMITS-FILE': 'commits.json',
        'INPUT_PR-METADATA-FILE': 'pr.json',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_MANIFEST-OUT': 'out/manifest_a.json',
        'INPUT_MARKDOWN-OUT': 'out/attestation_a.md',
      },
    });
    const resB = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'tree_b',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890abcdef1234567890abcdef12',
        'INPUT_COMMITS-FILE': 'commits.json',
        'INPUT_PR-METADATA-FILE': 'pr.json',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_MANIFEST-OUT': 'out/manifest_b.json',
      },
    });

    assert.equal(resA.exitCode, 0, resA.stderr || resA.stdout);
    assert.equal(resB.exitCode, 0, resB.stderr || resB.stdout);
    assert.equal(resA.outputs['manifest-sha256'], resB.outputs['manifest-sha256']);
    assert.equal(
      fs.readFileSync(path.join(fx.workspaceDir, 'out/manifest_a.json'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/manifest_b.json'), 'utf8'),
      'Canonical sorted-key JSON manifests must be byte-for-byte identical'
    );
    assert.equal(resA.outputs.tickets, 'REL-401,REL-402,REL-403');
    assert.equal(resA.outputs['artifact-count'], '2');

    // Verify SHA-256 matches direct node:crypto digest
    const expectedAlphaSha = crypto.createHash('sha256').update('payload-alpha').digest('hex');
    const manA = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/manifest_a.json'), 'utf8'));
    assert.equal(manA.artifacts[0].path, 'a.bin');
    assert.equal(manA.artifacts[0].sha256, expectedAlphaSha);

    // 2. Per-artifact byte ceiling fail-closed
    const bigFile = path.join(fx.workspaceDir, 'oversize.bin');
    fs.writeFileSync(bigFile, Buffer.alloc(4096, 0x41));
    const overRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'oversize.bin',
        'INPUT_MAX-ARTIFACT-BYTES': '2048',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(overRes.exitCode, 2);
    assert.match(overRes.stderr, /exceeds max-artifact-bytes limit/i);

    // 3. Free <= 25 artifacts passes, 26 fails closed; Pro Team offline .lic unlocks 26+ artifacts
    const capDir = path.join(fx.workspaceDir, 'cap26');
    fs.mkdirSync(capDir);
    for (let i = 1; i <= 25; i += 1) {
      fs.writeFileSync(path.join(capDir, `pkg_${String(i).padStart(2, '0')}.bin`), `art-${i}`);
    }
    const free25 = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'cap26',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(free25.exitCode, 0);

    fs.writeFileSync(path.join(capDir, 'pkg_26.bin'), 'art-26');
    const free26 = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'cap26',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(free26.exitCode, 2);

    const pro26 = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: fixedNow,
      publicKey: fx.publicKey,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'cap26',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(pro26.exitCode, 0, pro26.stderr || pro26.stdout);
    assert.equal(pro26.outputs.tier, 'team');
    assert.equal(pro26.outputs['artifact-count'], '26');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('All SOC 2 CC8.1 policy rules (RL-001..RL-007), SARIF v2.1.0, baseline checksum drift, Pro Ed25519 signing, waivers, and prototype pollution safety', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T14:00:00Z');

    // RL-001 (empty dir), RL-002 (missing version + bad sha), RL-003 (unlinked commit), RL-004 (self-approved PR), RL-005 (secret in commit), RL-007 (signing-key without Pro)
    const emptyDir = path.join(fx.workspaceDir, 'empty_rel');
    fs.mkdirSync(emptyDir);
    const badCommits = path.join(fx.workspaceDir, 'bad_commits.json');
    const leakedAws = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
    fs.writeFileSync(
      badCommits,
      JSON.stringify([{ sha: '1111111', message: `hotfix deploy key ${leakedAws}`, author: 'dev1' }])
    );
    const selfPr = path.join(fx.workspaceDir, 'self_pr.json');
    fs.writeFileSync(
      selfPr,
      JSON.stringify({ number: 5, title: 'hotfix', body: 'no ticket', author: 'dev1', approvers: ['dev1'] })
    );

    const failAll = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        'INPUT_ARTIFACTS-PATH': 'empty_rel',
        'INPUT_COMMIT-SHA': 'not-a-hex-sha!',
        'INPUT_COMMITS-FILE': 'bad_commits.json',
        'INPUT_PR-METADATA-FILE': 'self_pr.json',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_SIGNING-KEY-FILE': fx.orgSignPrivPath,
        'INPUT_SARIF-FILE': 'out/cc81.sarif',
      },
    });
    assert.equal(failAll.exitCode, 1);
    const sarif = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/cc81.sarif'), 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    const rulesHit = new Set(sarif.runs[0].results.map((r) => r.ruleId));
    for (const r of ['RL-001', 'RL-002', 'RL-003', 'RL-004', 'RL-005', 'RL-007']) {
      assert.ok(rulesHit.has(r), `Expected policy rule ${r} in SARIF`);
    }
    assert.equal(JSON.stringify(sarif).includes(leakedAws), false, 'SARIF must never echo scrubbed secret');

    // RL-006 baseline checksum drift detection + Pro org Ed25519 manifest signing & verification + waiver policy
    const baseRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_SIGNING-KEY-FILE': fx.orgSignPrivPath,
        'INPUT_MANIFEST-OUT': 'out/signed_baseline.json',
      },
    });
    assert.equal(baseRes.exitCode, 0, baseRes.stderr || baseRes.stdout);
    const signedMan = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/signed_baseline.json'), 'utf8'));
    assert.equal(signedMan.attestationSignature.algorithm, 'Ed25519');
    assert.equal(signedMan.attestationSignature.manifestSha256, signedMan.manifest_sha256);

    // Mutate artifact -> RL-006 drift violation
    fs.writeFileSync(path.join(fx.distDir, 'app-v2.14.0.tar.gz'), 'tampered-release-tarball\n');
    const driftRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_BASELINE-MANIFEST': 'out/signed_baseline.json',
      },
    });
    assert.equal(driftRes.exitCode, 1);
    assert.ok(driftRes.attestation.violations.some((v) => v.ruleId === 'RL-006'));

    // Pro waiver policy waives RL-006 cleanly
    const polFile = path.join(fx.workspaceDir, 'waiver.json');
    fs.writeFileSync(polFile, JSON.stringify({ waivedRules: ['RL-006'] }));
    const waivedRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_BASELINE-MANIFEST': 'out/signed_baseline.json',
        'INPUT_POLICY-FILE': 'waiver.json',
      },
    });
    assert.equal(waivedRes.exitCode, 0);
    assert.equal(waivedRes.attestation.waivedCount, 1);

    // Prototype pollution check on safeJsonParse & canonicalJsonStringify
    const polluted = safeJsonParse('{"__proto__":{"pwn":true},"b":2,"a":1}');
    assert.equal(({}).pwn, undefined);
    assert.equal(Object.hasOwn(polluted, '__proto__'), false);
    assert.match(canonicalJsonStringify({ z: 1, a: { d: 4, c: 3 } }), /"a": \{\n\s+"c": 3,\n\s+"d": 4/);
    assert.deepEqual(extractTicketKeys('REL-10 and SEC-99 and REL-10'), ['REL-10', 'SEC-99']);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Zero-echo secret redaction across all 8 output surfaces, zero prose false positives on Basic/Bearer English phrases, and 512 KiB ReDoS ceiling', async () => {
  const fx = buildFixtures();
  try {
    // 1. Plain English prose MUST produce ZERO false positives!
    const proseLines = [
      'Basic authentication is disabled across public endpoints.',
      'Basic incompatibilities were resolved in v2.14.0.',
      'Bearer authentication header documentation updated.',
      'BASIC AUTHENTICATION deprecation warning removed.',
      'Basic configuration and Bearer authorization overview.',
    ];
    for (const line of proseLines) {
      const r = redactReleaseText(line);
      assert.equal(r.redactionCount, 0, `False positive on plain English prose: "${line}"`);
      assert.equal(r.redactedText, line);
    }
    assert.equal(isRealBasicCredential('authentication'), false);
    assert.equal(isRealBasicCredential('AUTHENTICATION'), false);
    assert.equal(isRealBasicCredential('incompatibilities'), false);
    assert.equal(isRealBearerCredential('authentication'), false);

    // 2. Real Basic dXNlcjpwYXNz, Authorization: Basic ..., real Bearer tokens, and JSON-quoted credential keys MUST be caught & redacted!
    const shortBasic = Buffer.from('user:pass').toString('base64'); // dXNlcjpwYXNz
    const realBearer = ['tok', '_live_9f8e7d6c5b4a3210xyz'].join('');
    const realAws = ['AK', 'IA', 'REALSECRETKEY1234'].join('').slice(0, 20);
    const realGh = ['gh', 'p_', 'ReleaseMetaLeakedToken0123456789abcd'].join('');
    const sampleLeak = `Authorization: Basic ${shortBasic} | Bearer ${realBearer} | ${realAws} | ${realGh}`;
    const red = redactReleaseText(sampleLeak);
    assert.equal(red.redactionCount, 4);
    for (const s of [shortBasic, realBearer, realAws, realGh]) {
      assert.equal(red.redactedText.includes(s), false);
    }

    const jsonQuoted = '{"api_key":"supersecretvalue999","password":"myPassword999"}';
    const jsonRed = redactReleaseText(jsonQuoted);
    assert.equal(jsonRed.redactionCount, 2, 'JSON-quoted api_key and password must both be redacted');
    assert.equal(jsonRed.redactedText.includes('supersecretvalue999'), false);
    assert.equal(jsonRed.redactedText.includes('myPassword999'), false);
    const sameKeyVal = redactReleaseText('password=password');
    assert.equal(sameKeyVal.redactedText, 'password=[REDACTED_SECRET]');

    // 2b. Baseline-manifest path/sha secrets and symlink notice secrets must be scrubbed across all outputs!
    const baselineSecret = ['AK', 'IA', 'BASELINESECRET987'].join('').slice(0, 20);
    const symNoticeSecret = ['gh', 'p_', 'SymlinkNoticeSecretToken1234567890ab'].join('');
    const symTestDir = path.join(fx.workspaceDir, 'sym_secret_dir');
    fs.mkdirSync(symTestDir);
    fs.writeFileSync(path.join(symTestDir, 'release.bin'), 'release-bytes');
    fs.symlinkSync(path.join(fx.workspaceDir, 'dist/app-v2.14.0.tar.gz'), path.join(symTestDir, `leak_${symNoticeSecret}.bin`));

    const baseSecretPath = path.join(fx.workspaceDir, 'baseline_with_secret.json');
    fs.writeFileSync(
      baseSecretPath,
      JSON.stringify({ artifacts: [{ path: `pkg_${baselineSecret}.tar.gz`, sha256: '0'.repeat(64) }] })
    );
    const baseLeakOut = path.join(fx.tmp, 'base_leak_sum.md');
    const baseLeakRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T14:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: baseLeakOut,
        'INPUT_ARTIFACTS-PATH': 'sym_secret_dir',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_BASELINE-MANIFEST': 'baseline_with_secret.json',
        'INPUT_MANIFEST-OUT': 'out/base_leak_manifest.json',
        'INPUT_SARIF-FILE': 'out/base_leak.sarif',
      },
    });
    assert.equal(baseLeakRes.exitCode, 1);
    const leakSurfaces = [
      baseLeakRes.stdout,
      baseLeakRes.stderr,
      fs.readFileSync(baseLeakOut, 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/base_leak_manifest.json'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/base_leak.sarif'), 'utf8'),
    ];
    for (const s of leakSurfaces) {
      assert.equal(s.includes(baselineSecret), false, 'Baseline secret path must never leak into outputs');
      assert.equal(s.includes(symNoticeSecret), false, 'Symlink notice secret must never leak into outputs');
    }

    // Explicit Authorization headers (even short/lowercase) and 12-char mixed Bearer tokens MUST redact; null-proto safe
    const headerRed = redactReleaseText(
      'Authorization: Basic foo12345 | Authorization: Bearer mylowercasetoken | Bearer AbCdEfGh1234'
    );
    assert.equal(headerRed.redactionCount, 3);
    assert.equal(headerRed.redactedText.includes('foo12345'), false);
    assert.equal(headerRed.redactedText.includes('mylowercasetoken'), false);
    assert.equal(headerRed.redactedText.includes('AbCdEfGh1234'), false);
    const nullProtoObj = Object.create(null);
    nullProtoObj.note = 'clean';
    assert.doesNotThrow(() => redactReleaseText(nullProtoObj));

    // 3. 512 KiB truncated PEM ReDoS ceiling (< 150ms)
    const dash = '-----';
    const truncPem = [dash, 'BEGIN ', 'RSA ', 'PRIVATE ', 'KEY', dash].join('') + '\n' + 'A'.repeat(512 * 1024);
    const t0 = performance.now();
    const pemRes = redactReleaseText(truncPem);
    assert.ok(performance.now() - t0 < 150, '512 KiB truncated PEM redaction must finish < 150ms');
    assert.equal(pemRes.redactionCount, 1);

    // 4. End-to-end zero-echo across ALL 8 output surfaces (stdout, stderr, GITHUB_OUTPUT, SUMMARY, SARIF, manifest JSON, Markdown pack, PR comment)
    const now = new Date('2026-12-25T14:00:00Z');
    const outFile = path.join(fx.tmp, 'gh_out.txt');
    const sumFile = path.join(fx.tmp, 'gh_sum.md');
    const evFile = path.join(fx.tmp, 'ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 71 } }));

    const leakyCommitsPath = path.join(fx.workspaceDir, 'leaky_commits.json');
    fs.writeFileSync(
      leakyCommitsPath,
      JSON.stringify([{ sha: 'abcdef1234567890', message: `REL-500 ${sampleLeak}`, author: 'dev' }])
    );

    const canaryGhTok = ['tok', '_rl_gh_canary_', '99887766'].join('');
    const canaryEnvLic = ['lic', '_rl_env_canary_', '11223344'].join('');
    const postedComments = [];
    const mockFetch = async (url, init) => {
      if (init.method === 'GET') return { status: 200, headers: new Headers(), json: async () => [] };
      postedComments.push({ method: init.method, url, body: JSON.parse(init.body).body });
      return { status: 201, headers: new Headers(), json: async () => ({ id: 801 }) };
    };

    const res = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        'INPUT_LICENSE-KEY': fx.licJson,
        'INPUT_GITHUB-TOKEN': canaryGhTok,
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'leaky_commits.json',
        'INPUT_MANIFEST-OUT': 'out/m.json',
        'INPUT_MARKDOWN-OUT': 'out/m.md',
        'INPUT_SARIF-FILE': 'out/m.sarif',
      },
    });
    assert.equal(res.exitCode, 1);

    const lines = res.stdout.trimEnd().split('\n');
    const firstNonMask = lines.findIndex((l) => !l.startsWith('::add-mask::'));
    assert.ok(firstNonMask > 0);
    const maskBlock = lines.slice(0, firstNonMask).join('\n');
    assert.ok(maskBlock.includes(`::add-mask::${canaryGhTok}`));
    assert.ok(maskBlock.includes(`::add-mask::${canaryEnvLic}`));
    assert.ok(maskBlock.includes(`::add-mask::${fx.teamLic.signature}`));
    assert.ok(maskBlock.includes(`::add-mask::${fx.teamLic.licenseId}`));

    const surfaces = {
      stdout: stripAddMaskLines(res.stdout),
      stderr: res.stderr,
      githubOutput: fs.readFileSync(outFile, 'utf8'),
      stepSummary: fs.readFileSync(sumFile, 'utf8'),
      sarif: fs.readFileSync(path.join(fx.workspaceDir, 'out/m.sarif'), 'utf8'),
      manifestJson: fs.readFileSync(path.join(fx.workspaceDir, 'out/m.json'), 'utf8'),
      markdownPack: fs.readFileSync(path.join(fx.workspaceDir, 'out/m.md'), 'utf8'),
      prComment: postedComments[0]?.body || '',
    };
    assert.doesNotThrow(() => JSON.parse(surfaces.manifestJson));
    assert.doesNotThrow(() => JSON.parse(surfaces.sarif));

    for (const [name, content] of Object.entries(surfaces)) {
      for (const secret of [canaryGhTok, canaryEnvLic, fx.teamLic.signature, shortBasic, realBearer, realAws, realGh]) {
        assert.equal(content.includes(secret), false, `Secret leaked into ${name}`);
      }
    }
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Runner hardening: action.yml defaults injection, dangling symlink & symlinked workspace, collectAllowedRoots omitting /tmp, SSRF/NAT64/Link pagination, EISDIR, scrub-before-escape/truncate caps, pinned Ed25519, and dist/index.mjs subprocess', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T14:00:00Z');

    // 1. Dynamically parse ALL non-empty defaults from action.yml and inject as INPUT_<UPPER-HYPHEN>
    const actionYmlText = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
    const injectedDefaults = {};
    let curInput = null;
    for (const line of actionYmlText.split('\n')) {
      const m = line.match(/^  ([a-z0-9-]+):\s*$/);
      if (m) {
        curInput = m[1];
        continue;
      }
      if (/^[a-z]/.test(line)) {
        curInput = null;
        continue;
      }
      if (curInput) {
        const dm = line.match(/^\s+default:\s*'([^']*)'\s*$/);
        if (dm && dm[1] !== '') {
          injectedDefaults[`INPUT_${curInput.toUpperCase()}`] = dm[1];
        }
      }
    }
    assert.equal(injectedDefaults['INPUT_MAX-FILES'], undefined, 'max-files default must be empty in action.yml');
    const defaultsRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        ...injectedDefaults,
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_SHA: 'abcdef1234567890',
        GITHUB_REF_NAME: 'v2.14.0',
        'INPUT_ARTIFACTS-PATH': 'dist',
      },
    });
    assert.equal(defaultsRes.exitCode, 0, defaultsRes.stderr || defaultsRes.stdout);

    // 2a. Dangling symlink write escape -> exit 2 AND outside file never created
    const outsideDir = path.join(fx.tmp, 'outside_area');
    fs.mkdirSync(outsideDir);
    const outsidePwn = path.join(outsideDir, 'pwned.json');
    fs.symlinkSync(outsidePwn, path.join(fx.workspaceDir, 'dangling_man.json'));
    const dangRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_MANIFEST-OUT': 'dangling_man.json',
      },
    });
    assert.equal(dangRes.exitCode, 2);
    assert.equal(fs.existsSync(outsidePwn), false);

    // 2b. Symlinked workspace alias -> normal relative write succeeds (exit 0)
    const wsLink = path.join(fx.tmp, 'ws_alias');
    fs.symlinkSync(fx.workspaceDir, wsLink);
    const symWsRes = await runReleaseLedgerAction({
      cwd: wsLink,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: wsLink,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_MANIFEST-OUT': 'out/sym_man.json',
      },
    });
    assert.equal(symWsRes.exitCode, 0, symWsRes.stderr || symWsRes.stdout);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'out/sym_man.json')), true);

    // 3. collectAllowedRoots omits os.tmpdir() when GITHUB_WORKSPACE or RUNNER_TEMP is set
    const rootsWithRunner = collectAllowedRoots(fx.workspaceDir, {
      GITHUB_WORKSPACE: fx.workspaceDir,
      RUNNER_TEMP: fx.runnerTempDir,
    });
    assert.equal(rootsWithRunner.includes(fs.realpathSync(os.tmpdir())), false);
    const sharedTmpLic = path.join(fx.tmp, 'outside_tmp.lic');
    fs.writeFileSync(sharedTmpLic, fx.licJson);
    const tmpRefused = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_LICENSE-FILE': sharedTmpLic,
      },
    });
    assert.equal(tmpRefused.exitCode, 2);

    // 4. Pre-URL traversal + full 8-hextet IPv6 normalization SSRF blocks + redirect: error + 2-page Link pagination
    assert.equal(validateGithubApiUrl('https://api.github.com/v3/../admin').ok, false);
    assert.equal(validateGithubApiUrl('https://api.github.com/v3/%2e%2e/admin').ok, false);
    assert.equal(validateGithubApiUrl('https://127.0.0.1:8443/?q=1').ok, false);
    assert.equal(validateGithubApiUrl('https://169.254.169.254').ok, false);
    assert.equal(validateGithubApiUrl('https://[::127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[::169.254.169.254]').ok, false);
    assert.equal(validateGithubApiUrl('https://[2002:7f00:1::1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[100::1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[2001:db8::1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[2001::1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[64:ff9b::127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[64:ff9b:1::10.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[::ffff:0:127.0.0.1]').ok, false);
    assert.equal(validateGithubApiUrl('https://[2606:50c0:8000::153]').ok, true);

    // 4a-extra. Truncation fails closed on Pro tier AND distinguishes explicit max-files (<25) on Free tier
    const truncDir = path.join(fx.workspaceDir, 'trunc_three');
    fs.mkdirSync(truncDir);
    fs.writeFileSync(path.join(truncDir, 'A_file.bin'), '1');
    fs.writeFileSync(path.join(truncDir, 'a_file.bin'), '2');
    fs.writeFileSync(path.join(truncDir, 'Z_file.bin'), '3');

    const proTrunc = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'trunc_three',
        'INPUT_MAX-FILES': '2',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(proTrunc.exitCode, 2, 'Pro tier must fail closed when max-files truncates artifacts');
    assert.match(proTrunc.stderr, /max-files limit/i);

    const freeExplicitMax = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'trunc_three',
        'INPUT_MAX-FILES': '2',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(freeExplicitMax.exitCode, 2);
    assert.match(freeExplicitMax.stderr, /max-files limit/i);
    assert.equal(/Free tier is capped at <= 25/.test(freeExplicitMax.stderr), false);

    // Locale-independent UTF-16 code-unit sort: uppercase 'Z' (0x5A) precedes lowercase 'a' (0x61) deterministically
    const orderAtt = buildReleaseAttestation({
      artifacts: [
        { path: 'a_file.bin', sha256: '2'.repeat(64), sizeBytes: 1 },
        { path: 'Z_file.bin', sha256: '3'.repeat(64), sizeBytes: 1 },
        { path: 'A_file.bin', sha256: '1'.repeat(64), sizeBytes: 1 },
      ],
      commitSha: 'abcdef1234567890',
      releaseVersion: 'v2.14.0',
      timestampUtc: now.toISOString(),
    });
    assert.deepEqual(
      orderAtt.artifacts.map((a) => a.path),
      ['A_file.bin', 'Z_file.bin', 'a_file.bin'],
      'Artifact sort must use locale-independent UTF-16 code-unit order'
    );

    const evFile = path.join(fx.tmp, 'page_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 55 } }));
    const apiTok = ['tok', '_rl_api_', '55667788'].join('');
    const calls = [];
    const pagedRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async (url, init) => {
        calls.push({ method: init.method, url, redirect: init.redirect });
        if (init.method === 'GET' && !url.includes('page=2')) {
          return {
            status: 200,
            headers: new Headers({
              link: '<https://api.github.com/repos/lhphong09t2/demo-repo/issues/55/comments?per_page=100&page=2>; rel="next"',
            }),
            json: async () => [{ id: 1, body: 'other' }],
          };
        }
        if (init.method === 'GET' && url.includes('page=2')) {
          return {
            status: 200,
            headers: new Headers(),
            json: async () => [{ id: 404, body: `${PR_COMMENT_MARKER}\nold` }],
          };
        }
        return { status: 200, headers: new Headers(), json: async () => ({ id: 404 }) };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': apiTok,
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(pagedRes.exitCode, 0);
    assert.equal(calls.length, 3);
    assert.equal(calls[2].method, 'PATCH');
    assert.ok(calls.every((c) => c.redirect === 'error'));

    // 4b. Opt-in fetch-pr-metadata verifies independent reviewer approval & ticket extraction via paginated reviews
    const prApiRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async (url) => {
        if (url.endsWith('/pulls/55')) {
          return {
            status: 200,
            headers: new Headers(),
            json: async () => ({ title: 'REL-777 Ship release', body: 'Basic authentication is disabled.', user: { login: 'author1' } }),
          };
        }
        return {
          status: 200,
          headers: new Headers(),
          json: async () => [{ user: { login: 'reviewer2' }, state: 'APPROVED' }],
        };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': apiTok,
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(prApiRes.exitCode, 0, prApiRes.stderr || prApiRes.stdout);
    assert.equal(prApiRes.outputs.tickets, 'REL-777');

    // 5. EISDIR on manifest-out flushes ::add-mask:: cleanly
    fs.mkdirSync(path.join(fx.workspaceDir, 'is_dir_collision'));
    const eisdirRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_MANIFEST-OUT': 'is_dir_collision',
      },
    });
    assert.equal(eisdirRes.exitCode, 2);
    assert.ok(eisdirRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`));

    // 6. Scrub BEFORE escape & truncate caps (65,536 B PR comment & 1 MiB summary) + GITHUB_OUTPUT heredoc
    const htmlSec = 'sec<>&"\'rl';
    const scrubFn = (s) => String(s ?? '').split(htmlSec).join('[REDACTED]');
    const manyArts = Array.from({ length: 700 }, (_, i) => ({
      path: `build-${i}/<script>${htmlSec}.tar.gz`,
      sizeBytes: 1024 + i,
      sha256: 'a'.repeat(64),
    }));
    const bigAtt = buildReleaseAttestation({
      artifacts: manyArts,
      commitSha: 'abcdef1234567890',
      environment: 'production',
      releaseVersion: 'v2.14.0',
      timestampUtc: now.toISOString(),
    });
    const prMd = buildSafeMarkdownReport(bigAtt, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: 'team',
      scrub: scrubFn,
    });
    assert.equal(prMd.includes(htmlSec), false);
    assert.equal(prMd.includes('sec&lt;&gt;&amp;'), false);
    assert.equal(prMd.includes('<script>'), false);
    assert.ok(Buffer.byteLength(prMd, 'utf8') <= MAX_PR_COMMENT_BYTES);
    assert.ok(prMd.startsWith(PR_COMMENT_MARKER));

    const hugeArts = Array.from({ length: 8500 }, (_, i) => ({
      path: `release-packages/service-${i}/very-long-artifact-bundle-name-${i}.tar.gz`,
      sizeBytes: 2048,
      sha256: 'b'.repeat(64),
    }));
    const hugeAtt = buildReleaseAttestation({
      artifacts: hugeArts,
      commitSha: 'abcdef1234567890',
      environment: 'production',
      releaseVersion: 'v2.14.0',
      timestampUtc: now.toISOString(),
    });
    const sumMd = buildSafeMarkdownReport(hugeAtt, {
      maxBytes: MAX_STEP_SUMMARY_BYTES,
      includeMarker: false,
      tier: 'enterprise',
      scrub: scrubFn,
    });
    assert.ok(Buffer.byteLength(sumMd, 'utf8') <= MAX_STEP_SUMMARY_BYTES);
    assert.match(sumMd, /truncated to 1048576 bytes limit/i);

    assert.equal(/[<>\[\]()`|\x00-\x1f\uD800-\uDFFF]/.test(escapeHtmlMarkdown('<img onerror=1>[txt](url)|`code`\x00\uD800')), false);
    assert.match(formatGithubOutputs({ tickets: 'REL-1\npassed=true' }), /^tickets<<REVCLAVE_EOF_[a-f0-9]{32}\n/);

    // 7. Pinned 44-byte Ed25519 key + zero env pubkey override + starter offline refusal
    const spkiBuf = Buffer.from(DEFAULT_PUBLIC_KEY_SPKI_B64, 'base64');
    assert.equal(spkiBuf.length, 44);
    assert.equal(crypto.createPublicKey({ key: spkiBuf, format: 'der', type: 'spki' }).asymmetricKeyType, 'ed25519');
    const pubPem = fx.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const envBypass = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        RELEASELEDGER_LICENSE_PUBKEY_PEM: pubPem,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(envBypass.exitCode, 2);
    assert.equal(verifyOfflineLicense({ ...fx.teamLic, plan: 'starter' }, { publicKey: fx.publicKey, nowDate: now }).valid, false);

    // 8. Real node20 subprocess test on dist/index.mjs
    const subOk = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_SHA: 'abcdef1234567890',
        GITHUB_REF_NAME: 'v2.14.0',
        'INPUT_ARTIFACTS-PATH': 'dist',
      },
    });
    assert.equal(subOk.status, 0, subOk.stderr || subOk.stdout);
    assert.match(subOk.stdout, /RevClamp ReleaseLedger CI Gate: PASS/);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Static and governance invariants: pure node20 dist/index.mjs zero-shell, lhphong09t2 GitHub URLs, honest pending framing, pull_request_target warning, pure 7-bit ASCII, zero console.log in lib/, and sanitization clean', () => {
  const actionYml = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
  assert.match(actionYml, /name:\s*'RevClamp ReleaseLedger CI Gate'/);
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'dist\/index\.mjs'/);
  assert.equal(/using:\s*['"]?composite/i.test(actionYml), false);
  assert.equal(/\$\{\{\s*github\.event\./i.test(actionYml), false);

  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  const securityMd = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
  const pkgJson = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8');
  assert.match(readme, /pull_request_target/);
  assert.match(securityMd, /pull_request_target/);
  assert.match(readme, /uses:\s*lhphong09t2\/releaseledger-github-action@v1/);
  assert.match(pkgJson, /https:\/\/github\.com\/lhphong09t2\/releaseledger-github-action\.git/);
  assert.match(readme, /pending Atlassian Marketplace review/i);
  assert.equal(readme.includes(['9188', '10439'].join('')), false, 'Must never link pending ReleaseLedger Jira listing ID');
  assert.ok(readme.includes('186366063'), 'Must link live AuditPack for Jira');
  assert.ok(readme.includes('https://releaseledger-cli.revclamp.com/'));
  assert.equal(readme.includes('https://tools.revclamp.com/release-attestation/'), false);

  const runtimeFiles = [
    'dist/index.mjs',
    'lib/action_runner.mjs',
    'lib/artifact_hasher.mjs',
    'lib/attestation_engine.mjs',
    'lib/license_engine.mjs',
    'lib/secret_redactor.mjs',
  ];
  for (const rel of runtimeFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/\bchild_process\b|\bexecSync\b|\bspawnSync\b/.test(src), false, `${rel} must not invoke shell/child_process`);
    if (rel.startsWith('lib/')) {
      assert.equal(/\bconsole\.log\b/.test(src), false, `${rel} must not call console.log`);
    }
  }

  const allFiles = [
    'package.json',
    'action.yml',
    'LICENSE',
    'COMMERCIAL.md',
    'README.md',
    'SECURITY.md',
    ...runtimeFiles,
    'test/action.test.mjs',
  ];
  const licenseTxt = fs.readFileSync(path.join(pkgDir, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');

  const personalToken = ['phon', 'gle'].join('');
  const retiredBrandRe = new RegExp(['cert', 'lens'].join('[-_]?'), 'i');
  const githubOrgRe = new RegExp(['github\\.com/rev', 'clamp|uses:\\s*rev', 'clamp/'].join(''), 'i');
  const forbiddenRe = new RegExp(
    [
      ['Flow', 'Bench'].join('') + '\\s+Lab',
      ['Runs', 'on', 'Atlassian'].join('\\s+'),
      'SOC\\s*2\\s+certified',
    ].join('|'),
    'i'
  );
  const metadataRe = new RegExp(
    '\\[(' + ['G', 'GF', 'O', 'A', 'S', 'SO', 'GO', 'GS', 'X'].join('|') + ')\\]|' +
    ['Rou', 'nd'].join('') + '\\s+[0-9]+|' +
    ['DEL', 'IB-T'].join(''),
    'i'
  );

  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/[^\x09\x0A\x0D\x20-\x7E]/.test(src), false, `${rel} must be pure 7-bit ASCII`);
    assert.equal(src.toLowerCase().includes(personalToken), false, `${rel} must not contain personal paths`);
    assert.equal(retiredBrandRe.test(src), false, `${rel} must not contain retired brand name`);
    if (!rel.endsWith('.test.mjs')) {
      assert.equal(githubOrgRe.test(src), false, `${rel} must use lhphong09t2 instead of banned GitHub org`);
      assert.equal(forbiddenRe.test(src), false, `${rel} contains forbidden claim`);
      assert.equal(metadataRe.test(src), false, `${rel} contains deliberation metadata`);
      const hits = scanStandaloneSanitization(src);
      assert.deepEqual(hits, [], `${rel} failed standalone sanitization: ${JSON.stringify(hits)}`);
    }
  }
});

test('formatSarif scrubs secrets, handles 100 KB unclosed PEM in <50ms, normalizes URIs, and guards rule lookup', () => {
  const attTok = ['AT', 'ATT3x'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWx';
  const ghpTok = ['gh', 'p'].join('') + '_' + 'B'.repeat(32);
  const awsTok = ['AK', 'IA'].join('') + '1234567890ABCDEF';
  const stripeTok = ['sk_', 'live_'].join('') + 'C'.repeat(24);
  const bearerSecret = 'dT9aB2cE4fG6hJ8kM1nP3qR5sU7v';
  const bearerTok = 'Bearer ' + bearerSecret;
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemBody = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/\n'.repeat(1650);
  const tailMarker = pemBody.slice(-48, -1);

  const t0 = performance.now();
  const raw = formatSarif({
    manifestSha256: '0'.repeat(64),
    violations: [
      {
        ruleId: 'toString',
        control: 'CC8.1',
        target: '../../etc/passwd',
        message: `${attTok} ${ghpTok} ${awsTok} ${stripeTok} ${bearerTok}\n${pemHdr}\n${pemBody}`,
      },
      {
        ruleId: 'RL-001',
        control: 'CC8.1',
        target: '/etc/shadow',
        message: 'Clean violation.',
      },
      {
        ruleId: 'RL-002',
        control: 'CC8.1',
        target: 'C:\\repo\\..\\dist\\app.zip',
        message: 'Windows traversal test.',
      },
    ],
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `SARIF 100 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
  for (const leaked of [attTok, ghpTok, awsTok, stripeTok, bearerSecret, pemHdr, tailMarker, '../', '/etc/shadow', 'C:/']) {
    assert.equal(raw.includes(leaked), false, `SARIF leaked ${leaked.slice(0, 12)}`);
  }
  const sarif = JSON.parse(raw);
  const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  assert.deepEqual(uris, ['etc/passwd', 'etc/shadow', 'repo/dist/app.zip']);
});

test('Adversarial hardening: depth truncation fail-closed, strict numeric and JSON schema validation, zero-width/orphan PEM redaction, and symlink env-file refusal', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T14:00:00Z');

    // 1. Directory nesting past MAX_DIR_DEPTH (32) sets truncatedByDepth and fails closed with exit 2
    const deepRoot = path.join(fx.workspaceDir, 'deep_rl');
    let cur = deepRoot;
    fs.mkdirSync(cur);
    for (let i = 0; i < 36; i += 1) {
      cur = path.join(cur, `d${i}`);
      fs.mkdirSync(cur);
    }
    fs.writeFileSync(path.join(cur, 'pkg.bin'), 'artifact-bytes');
    const deepHash = await hashReleaseArtifacts(deepRoot, { maxFiles: 100 });
    assert.equal(deepHash.truncated, true);
    assert.equal(deepHash.truncatedByDepth, true);
    assert.ok(deepHash.notices.some((n) => /maximum directory depth/i.test(n)));
    const deepAction = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'deep_rl',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(deepAction.exitCode, 2);
    assert.match(deepAction.stderr, /maximum safe scan depth/i);

    // 2. Strict decimal validation rejects scientific notation and decimal floats
    for (const badEnv of [
      { 'INPUT_MAX-ARTIFACT-BYTES': '1e4' },
      { 'INPUT_MAX-ARTIFACT-BYTES': '2048.0' },
      { 'INPUT_MAX-FILES': '1e1' },
      { 'INPUT_MAX-FILES': '5.0' },
    ]) {
      const r = await runReleaseLedgerAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          'INPUT_ARTIFACTS-PATH': 'dist',
          'INPUT_RELEASE-VERSION': 'v2.14.0',
          'INPUT_COMMIT-SHA': 'abcdef1234567890',
          ...badEnv,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badEnv)}`);
    }

    // 3. Strict JSON schema validation for commits-file, pr-metadata-file, policy-file, and baseline-manifest
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_commits_field.json'), JSON.stringify({ commits: 'not-array' }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_commits_item.json'), JSON.stringify([null]));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_pr_arr.json'), JSON.stringify(['not-an-object']));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_pol.json'), JSON.stringify({ waivedRules: 'RL-006' }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_base_null.json'), JSON.stringify({ artifacts: [null] }));
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_base_sha.json'), JSON.stringify({ artifacts: [{ path: 'a.bin', sha256: 'short' }] }));
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'bad_base_dup.json'),
      JSON.stringify({
        artifacts: [
          { path: 'a.bin', sha256: '0'.repeat(64) },
          { path: 'a.bin', sha256: '1'.repeat(64) },
        ],
      })
    );
    for (const badCase of [
      { 'INPUT_COMMITS-FILE': 'bad_commits_field.json' },
      { 'INPUT_COMMITS-FILE': 'bad_commits_item.json' },
      { 'INPUT_PR-METADATA-FILE': 'bad_pr_arr.json' },
      { 'INPUT_BASELINE-MANIFEST': 'bad_base_null.json' },
      { 'INPUT_BASELINE-MANIFEST': 'bad_base_sha.json' },
      { 'INPUT_BASELINE-MANIFEST': 'bad_base_dup.json' },
    ]) {
      const r = await runReleaseLedgerAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          'INPUT_ARTIFACTS-PATH': 'dist',
          'INPUT_RELEASE-VERSION': 'v2.14.0',
          'INPUT_COMMIT-SHA': 'abcdef1234567890',
          ...badCase,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badCase)}`);
    }
    const badPolRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_POLICY-FILE': 'bad_pol.json',
      },
    });
    assert.equal(badPolRes.exitCode, 2);

    // Direct buildReleaseAttestation duplicate/invalid baseline safety
    const dupAtt = buildReleaseAttestation({
      artifacts: [{ path: 'a.bin', sha256: '0'.repeat(64), sizeBytes: 5 }],
      baselineManifest: {
        artifacts: [
          null,
          { path: 'a.bin', sha256: '0'.repeat(64) },
          { path: 'a.bin', sha256: '0'.repeat(64) },
          { path: 'b.bin', sha256: 'bad' },
        ],
      },
      commitSha: 'abcdef1234567890',
      releaseVersion: 'v2.14.0',
      timestampUtc: now.toISOString(),
    });
    assert.equal(dupAtt.passed, false);
    assert.equal(dupAtt.baselineSummary.matched, 1);
    assert.equal(dupAtt.baselineSummary.drifted, 3);
    assert.equal(dupAtt.violations.filter((v) => v.ruleId === 'RL-006').length, 3);

    // 4. Zero-width obfuscated tokens and orphan PEM END / Proc-Type markers redacted with zero echo
    const zw = String.fromCharCode(0x200b);
    const zwAws = ['AK', zw, 'IA', 'IOSFODNN7EXAMPLE'].join('');
    const zwGh = ['gh', 'p_', String.fromCharCode(0xfeff), 'ReleaseObfToken0123456789abcdefghij'].join('');
    const orphanEnd = ['-----', 'END ', 'RSA ', 'PRIVATE ', 'KEY', '-----'].join('');
    const procEnc = 'Proc-Type: 4,ENCRYPTED';
    const obfRes = redactReleaseText(`k=${zwAws} t=${zwGh} ${orphanEnd} ${procEnc}`);
    assert.ok(obfRes.redactionCount >= 4);
    for (const rawSecret of [zwAws, zwGh, orphanEnd, procEnc]) {
      assert.equal(obfRes.redactedText.includes(rawSecret), false);
    }

    // 5. Symlinked GITHUB_OUTPUT and GITHUB_STEP_SUMMARY fail closed without creating outside targets
    const outDir = path.join(fx.tmp, 'outside_env_rl');
    fs.mkdirSync(outDir);
    const outTarget = path.join(outDir, 'out.txt');
    const sumTarget = path.join(outDir, 'sum.md');
    const outLink = path.join(fx.tmp, 'rl_out_link.txt');
    const sumLink = path.join(fx.tmp, 'rl_sum_link.md');
    fs.symlinkSync(outTarget, outLink);
    fs.symlinkSync(sumTarget, sumLink);
    const symEnvRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outLink,
        GITHUB_STEP_SUMMARY: sumLink,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(symEnvRes.exitCode, 2);
    assert.equal(fs.existsSync(outTarget), false);
    assert.equal(fs.existsSync(sumTarget), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Redactor parity: 512 KiB KV/PEM zero-ReDoS, invisible/percent/\\uXXXX probes, whsec_/aws_secret/lookbehind, lastIndexOf @ URI, order-independent SAS, placeholder exemptions, and null-prototype canonicalizeObject', () => {
  // 1. Zero ReDoS on 512 KiB 'a'.repeat(...) + '=' and 'secret'.repeat(...)
  for (const payload of [
    'a'.repeat(512 * 1024) + '=',
    'a'.repeat(512 * 1024) + '=1; token=1',
    'secret'.repeat(85000),
  ]) {
    const t0 = performance.now();
    redactReleaseText(payload);
    assert.ok(performance.now() - t0 < 250, '512 KiB KV scan must finish < 250ms');
  }

  // 2. Linear redactPemBlocks on 512 KiB literal \n / \r\n PEM blocks
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemEnd = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
  assert.equal(
    redactReleaseText(`${pemHdr}\\r\\nMIIEpAIBAAKCAQEALitSecretBody\\n${pemEnd}`).redactedText.includes('LitSecretBody'),
    false
  );
  const t1 = performance.now();
  const truncLit = redactReleaseText(`${pemHdr}\\n${'A'.repeat(512 * 1024)}`);
  assert.ok(performance.now() - t1 < 250, '512 KiB unclosed literal-newline PEM must finish < 250ms');
  assert.equal(truncLit.redactedText, '[REDACTED_PRIVATE_KEY]');

  // 3. Invisible Unicode (\u034F, \u180E, \u00AD, \u202E), bounded 2-pass percent, \uXXXX, and combined decode probes
  const skPrefix = ['sk_', 'live_'].join('');
  const rkPrefix = ['rk_', 'live_'].join('');
  const whPrefix = ['wh', 'sec_'].join('');
  const obfAws = ['AK', String.fromCharCode(0x034f), 'IA', String.fromCharCode(0x180e), 'IOSFODNN7EXAMPLE'].join('');
  const dblPctGh = ['%2567h', 'p_', 'B'.repeat(32)].join('');
  const uEscSk = `${skPrefix}\\u0035${'1C'.repeat(12)}`;
  const combo = `\\u0073k_live_%35${'1D'.repeat(12)}`;
  for (const [sample, leaked] of [
    [`k=${obfAws}`, obfAws],
    [`t=${dblPctGh}`, 'B'.repeat(32)],
    [`s=${uEscSk}`, '1C'.repeat(12)],
    [`c=${combo}`, '1D'.repeat(12)],
  ]) {
    const r = redactReleaseText(sample);
    assert.ok(r.redactionCount >= 1, `Expected redaction for ${sample.slice(0, 16)}`);
    assert.equal(r.redactedText.includes(leaked), false, `Leaked fragment ${leaked.slice(0, 8)}`);
  }

  // 4. whsec_, mixed-case aws_secret_access_key, lookbehind example_sk_live_ / dummy_rk_live_, lastIndexOf('@') URI, order-independent SAS, live-prefix placeholders
  const awsSecVal = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY99887766ZZ';
  const whVal = `${whPrefix}AbCdEfGhIjKlMnOpQrStUvWx`;
  const exSk = `example_${skPrefix}${'E'.repeat(24)}`;
  const dmRk = `dummy_${rkPrefix}${'F'.repeat(24)}`;
  const phSk = `DUMMY_${skPrefix}${'G'.repeat(20)}`;
  const multi = [
    `Aws_Secret_Access_Key=${awsSecVal}`,
    `WH=${whVal}`,
    exSk,
    dmRk,
    phSk,
    'postgres://svc:p@ss@word@db.internal:5432/prod',
    'postgres://svc:FAKE_PASS@db.internal/app',
    'https://acct.blob.core.windows.net/c?sig=SasAlpha998877&sv=2022-11-02',
    'https://acct.blob.core.windows.net/c?sv=2022-11-02&SIG=SasUpper112233',
  ].join('\n');
  const mRes = redactReleaseText(multi);
  for (const secret of [
    awsSecVal,
    whVal,
    'E'.repeat(24),
    'F'.repeat(24),
    'G'.repeat(20),
    'p@ss@word',
    'FAKE_PASS',
    'SasAlpha998877',
    'SasUpper112233',
  ]) {
    assert.equal(mRes.redactedText.includes(secret), false, `Failed to redact ${secret}`);
  }

  // 5. safeJsonParse depth ceiling & Object.create(null) dangerous-key filtering
  assert.throws(() => safeJsonParse('['.repeat(140) + ']'.repeat(140)), (err) => err?.code === 'ERR_JSON_DEPTH');
  const parsedNull = safeJsonParse('{"ok":1,"__proto__":{"p":1},"constructor":{"prototype":{"q":2}}}');
  assert.equal(Object.getPrototypeOf(parsedNull), null);
  assert.equal(({}).p, undefined);
  assert.equal(({}).q, undefined);
  const canon = canonicalizeObject({ z: 1, __proto__: { bad: 1 }, constructor: { bad: 2 }, prototype: { bad: 3 }, a: { b: 2 } });
  assert.equal(Object.getPrototypeOf(canon), null);
  assert.equal(Object.getPrototypeOf(canon.a), null);
  assert.deepEqual(Object.keys(canon), ['a', 'z']);
});

test('Attestation hardening: BOM/NUL/ELOOP reads, traversal/SARIF, invisible-Unicode SoD/tickets/ignored/waivers, OWASP CSV, MD \\u2028/\\u2029, ::add-mask:: control guard, and zero-echo JSON errors', async () => {
  const fx = buildFixtures();
  try {
    const now = new Date('2026-12-25T14:00:00Z');

    // 1. readBoundedUtf8FileSync & streamHashSingleFile BOM/NUL/UTF-8/ELOOP/limit hardening
    const bom16Le = path.join(fx.workspaceDir, 'u16le.json');
    const bom16Be = path.join(fx.workspaceDir, 'u16be.json');
    const bom32Be = path.join(fx.workspaceDir, 'u32be.json');
    const lateNul = path.join(fx.workspaceDir, 'latenul.json');
    const badUtf8 = path.join(fx.workspaceDir, 'badutf8.json');
    fs.writeFileSync(bom16Le, Buffer.from([0xff, 0xfe, 0x7b, 0x00]));
    fs.writeFileSync(bom16Be, Buffer.from([0xfe, 0xff, 0x00, 0x7b]));
    fs.writeFileSync(bom32Be, Buffer.from([0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, 0x7b]));
    const bufLate = Buffer.alloc(12000, 0x41);
    bufLate[11000] = 0x00;
    fs.writeFileSync(lateNul, bufLate);
    fs.writeFileSync(badUtf8, Buffer.from([0xc3, 0x28]));
    for (const f of [bom16Le, bom16Be, bom32Be, lateNul, badUtf8]) {
      const r = readBoundedUtf8FileSync(f, 65536);
      assert.equal(r.ok, false, `Expected binary/non-UTF-8 refusal for ${path.basename(f)}`);
    }

    const symPath = path.join(fx.workspaceDir, 'sym_art.bin');
    fs.symlinkSync(path.join(fx.distDir, 'app-v2.14.0.tar.gz'), symPath);
    const symRead = readBoundedUtf8FileSync(symPath, 4096);
    assert.equal(symRead.ok, false);
    assert.match(symRead.error, /symbolic link/i);
    assert.equal(symRead.error.includes(fx.workspaceDir), false);
    const symHash = await streamHashSingleFile(symPath, 'sym_art.bin', 4096);
    assert.equal(symHash.ok, false);
    assert.match(symHash.error, /symbolic link/i);
    assert.equal((await streamHashSingleFile(path.join(fx.distDir, 'app-v2.14.0.tar.gz'), 'a.bin', -5)).exitCode, 2);

    // 2. hasPathTraversalSegment & sanitizeSarifUri
    const zw = String.fromCharCode(0x200b);
    for (const badPath of ['../secret', '%2e%2e/secret', `a/.${zw}./b`, 'file:///etc/passwd', 'C:/win', '/abs', 'a\0b']) {
      assert.equal(hasPathTraversalSegment(badPath), true, `Expected traversal flag for ${badPath}`);
    }
    assert.equal(hasPathTraversalSegment('dist/app-v2.14.0.tar.gz'), false);
    const ghTok = ['gh', 'p_', 'S'.repeat(32)].join('');
    const sarifUri = sanitizeSarifUri(`file://C:%5c.%2e%2f.${zw}.%2f${ghTok}/app.zip`);
    assert.equal(sarifUri.includes('..'), false);
    assert.equal(sarifUri.includes(ghTok), false);
    assert.equal(sarifUri, '[REDACTED_GITHUB_TOKEN]/app.zip');

    // 3. Invisible Unicode stripping in SoD, tickets, waivers, and ignored dirs
    const cgj = String.fromCharCode(0x034f);
    assert.deepEqual(extractTicketKeys(`PR${cgj}OJ-123`), ['PROJ-123']);
    const sodAtt = buildReleaseAttestation({
      artifacts: [{ path: 'a.bin', sha256: '0'.repeat(64), sizeBytes: 5 }],
      commitSha: 'abcdef1234567890',
      releaseVersion: 'v2.14.0',
      requireApproval: true,
      prMetadata: { number: 9, title: 'REL-1', author: 'alice', approvers: [`ali${zw}ce`] },
      timestampUtc: now.toISOString(),
    });
    assert.ok(sodAtt.violations.some((v) => v.ruleId === 'RL-004'));

    const waiveAtt = buildReleaseAttestation({
      artifacts: [],
      commitSha: 'abcdef1234567890',
      releaseVersion: 'v2.14.0',
      hasProLicense: true,
      proPolicy: { waivedRules: [`R${zw}L-001`] },
      timestampUtc: now.toISOString(),
    });
    assert.equal(waiveAtt.waivedCount, 1);

    const ignDir = path.join(fx.workspaceDir, `ign_${Date.now()}`);
    fs.mkdirSync(path.join(ignDir, `.g${zw}it`), { recursive: true });
    fs.writeFileSync(path.join(ignDir, `.g${zw}it`, 'config'), 'ignored');
    fs.writeFileSync(path.join(ignDir, 'real.bin'), 'bytes');
    const ignHash = await hashReleaseArtifacts(ignDir, { maxFiles: 10 });
    assert.deepEqual(ignHash.artifacts.map((a) => a.path), ['real.bin']);

    // Duplicate baseline path disguised with zero-width char fails closed
    fs.writeFileSync(
      path.join(fx.workspaceDir, 'dup_zw_base.json'),
      JSON.stringify({
        artifacts: [
          { path: 'a.bin', sha256: '0'.repeat(64) },
          { path: `a${zw}.bin`, sha256: '1'.repeat(64) },
        ],
      })
    );
    const dupZwRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_BASELINE-MANIFEST': 'dup_zw_base.json',
      },
    });
    assert.equal(dupZwRes.exitCode, 2);

    // 4. Expanded OWASP CSV formula neutralization & MD \u2028/\u2029 normalization
    for (const prefix of ['\u2212', '\uFE62', '\uFE63', '\uFE66', '\uFE6B', '\uFF1D', '\uFF0B', '\u00AD', '\u034F', '\u180E', '\u200B', '  ']) {
      const sample = `${prefix}=SUM(1,2)`;
      assert.equal(OWASP_FORMULA_RE.test(sample), true);
      assert.ok(escapeCsvCell(sample).startsWith('"\''));
    }
    const ls = String.fromCharCode(0x2028);
    const ps = String.fromCharCode(0x2029);
    assert.equal(escapeMarkdownCell(`a${ls}b${ps}c${String.fromCharCode(0x0085)}d`), 'a b cd');
    assert.equal(escapeHtmlMarkdown(`a${ls}b${ps}c${String.fromCharCode(0x009b)}d`), 'a b cd');

    // 5. ::add-mask:: rejects control chars/\u2028/\u2029 AND malformed commits JSON error scrubs secrets
    const ctrlSecret = `tok_${ls}ctrl_rl_99`;
    const leakCommit = ['sk_', 'live_', 'CommitJsonErrLeak1234567890'].join('');
    fs.writeFileSync(path.join(fx.workspaceDir, 'bad_commits_leak.json'), `{bad ${leakCommit}`);
    const errRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_GITHUB-TOKEN': ctrlSecret,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'bad_commits_leak.json',
      },
    });
    assert.equal(errRes.exitCode, 2);
    assert.equal(errRes.stdout.includes(`::add-mask::${ctrlSecret}`), false);
    assert.equal(errRes.stderr.includes(leakCommit), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Glob ** matching, finite limit validation, RUNNER_TEMP basename containment, and bounded GitHub API body reads', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    // 1. action.yml glob example (**/*.tar.gz,**/*.whl) matches root-level and nested files cleanly.
    assert.equal(matchSimpleGlob('**/*.tar.gz,**/*.whl', 'app.tar.gz'), true);
    assert.equal(matchSimpleGlob('**/*.tar.gz,**/*.whl', 'sub/dir/app.tar.gz'), true);
    assert.equal(matchSimpleGlob('**/*.tar.gz,**/*.whl', 'wheel.whl'), true);
    assert.equal(matchSimpleGlob('**/*.tar.gz,**/*.whl', 'app.zip'), false);
    assert.equal(matchSimpleGlob('dist/**/*.tar.gz', 'dist/app.tar.gz'), true);
    assert.equal(matchSimpleGlob('dist/**/*.tar.gz', 'dist/a/b/app.tar.gz'), true);
    assert.equal(matchSimpleGlob('dist/**', 'dist/a/b.tar.gz'), true);
    assert.equal(matchSimpleGlob('a/*/c.tar.gz', 'a/c.tar.gz'), false);
    assert.equal(matchSimpleGlob('a/*/c.tar.gz', 'a/b/c.tar.gz'), true);

    const globDir = path.join(fx.workspaceDir, 'glob_tree');
    fs.mkdirSync(path.join(globDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(globDir, 'root.tar.gz'), 'root-pkg');
    fs.writeFileSync(path.join(globDir, 'sub', 'nested.whl'), 'nested-whl');
    fs.writeFileSync(path.join(globDir, 'ignore.txt'), 'skip-me');
    const globRes = await hashReleaseArtifacts(globDir, { glob: '**/*.tar.gz,**/*.whl', maxFiles: 25 });
    assert.equal(globRes.ok, true);
    assert.deepEqual(
      globRes.artifacts.map((a) => a.path),
      ['root.tar.gz', 'sub/nested.whl']
    );

    // 2. Non-finite/invalid maxFiles and maxArtifactBytes fail closed instead of bypassing bounds via NaN.
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxFiles: NaN })).ok, false);
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxFiles: Infinity })).ok, false);
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxFiles: 0 })).ok, false);
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxArtifactBytes: NaN })).ok, false);
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxArtifactBytes: Infinity })).ok, false);
    assert.equal((await hashReleaseArtifacts(fx.distDir, { maxArtifactBytes: 0 })).ok, false);

    // 3. Single artifact inside RUNNER_TEMP (outside cwd) uses basename instead of ../../ traversal path.
    const tempArt = path.join(fx.runnerTempDir, 'temp-release.tar.gz');
    fs.writeFileSync(tempArt, 'temp-release-bytes');
    const tempRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        'INPUT_ARTIFACTS-PATH': tempArt,
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(tempRes.exitCode, 0, tempRes.stderr || tempRes.stdout);
    assert.equal(tempRes.attestation.artifacts.length, 1);
    assert.equal(tempRes.attestation.artifacts[0].path, 'temp-release.tar.gz');
    assert.equal(hasPathTraversalSegment(tempRes.attestation.artifacts[0].path), false);

    // 4. upsertPrComment cancels write response body, and fetchPrMetadataFromApi rejects malformed/oversized bodies.
    const evFile = path.join(fx.workspaceDir, 'pr_event_bounds.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 77 } }));
    const apiTok = ['gh', 'p', '_', 'B'.repeat(32)].join('');

    let writeBodyCancelled = 0;
    const commentRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async (_url, init) => {
        if (init.method === 'GET') {
          return {
            status: 200,
            headers: new Headers(),
            json: async () => [],
          };
        }
        return {
          status: 201,
          headers: new Headers(),
          body: { cancel: async () => { writeBodyCancelled += 1; } },
        };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': apiTok,
        'INPUT_POST-PR-COMMENT': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(commentRes.exitCode, 0);
    assert.equal(writeBodyCancelled, 1);

    let badLenCancelled = 0;
    const badLenRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => ({
        status: 200,
        headers: new Headers({ 'Content-Length': 'not-a-number' }),
        body: { cancel: async () => { badLenCancelled += 1; } },
        json: async () => ({ title: 'REL-1 ok' }),
      }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': apiTok,
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(badLenRes.exitCode, 0);
    assert.equal(badLenCancelled, 1);
    assert.match(badLenRes.stdout, /::warning::PR metadata fetch failed:/);

    let bigStreamCancelled = 0;
    const bigChunk = new Uint8Array(6 * 1024 * 1024);
    const bigStream = new ReadableStream({
      pull(controller) {
        controller.enqueue(bigChunk);
      },
      cancel() {
        bigStreamCancelled += 1;
      },
    });
    const bigRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => new Response(bigStream, { status: 200 }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': apiTok,
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(bigRes.exitCode, 0);
    assert.ok(bigStreamCancelled >= 1);
    assert.match(bigRes.stdout, /::warning::PR metadata fetch failed:.*size limit/i);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('bounded JWT scan completes within strict latency ceiling on 256 KiB adversarial input', () => {
  const t0 = performance.now();
  const res = redactReleaseText('-eyJ'.repeat(65536));
  const elapsedMs = performance.now() - t0;
  assert.equal(res.redactionCount, 0);
  assert.equal(elapsedMs < 250, true, `256 KiB JWT scan took ${elapsedMs.toFixed(1)}ms`);
});

test('single file excluded by glob reports scannedFiles=0 and invalid clock fails closed', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rl-action-excl-'));
  try {
    const filePath = path.join(tmp, 'app.txt');
    fs.writeFileSync(filePath, 'hello');
    const excluded = await hashReleaseArtifacts(filePath, { glob: '*.tar.gz', singleRelPath: 'app.txt' });
    assert.equal(excluded.ok, true);
    assert.equal(excluded.scannedFiles, 0);
    assert.equal(excluded.artifacts.length, 0);

    const actionExcl = await runReleaseLedgerAction({
      cwd: tmp,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: tmp,
        'INPUT_ARTIFACTS-PATH': 'app.txt',
        INPUT_GLOB: '*.tar.gz',
        'INPUT_RELEASE-VERSION': 'v1.0.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(actionExcl.exitCode, 1);
    assert.equal(actionExcl.outputs['artifact-count'], '0');
    assert.ok(actionExcl.attestation.violations.some((v) => v.ruleId === 'RL-001'));

    const badClock = await runReleaseLedgerAction({
      cwd: tmp,
      nowDate: new Date('invalid'),
      env: {
        GITHUB_WORKSPACE: tmp,
        'INPUT_ARTIFACTS-PATH': 'app.txt',
      },
    });
    assert.equal(badClock.exitCode, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('formatTerminal neutralizes workflow commands and require-approval fails closed when PR metadata API fetch fails', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    // 1. formatTerminal strips newlines, C0/C1 controls, and Unicode line separators
    const term = formatTerminal(
      {
        passed: false,
        manifestSha256: '0'.repeat(64),
        manifest: {
          releaseVersion: 'v1.0.0\n::warning::ver',
          commitSha: 'abcdef1234567890',
          environment: 'production',
          artifacts: [],
          tickets: [],
          waivedCount: 0,
          secretsScrubbedCount: 0,
          violations: [
            {
              ruleId: 'RL-006',
              control: 'CC8.1',
              target: 'x\n::error::forged\n::stop-commands::t',
              message: 'Hash mismatch\r\n::notice::spoof\u2028tail',
            },
          ],
        },
      },
      'Free\n::error::banner'
    );
    assert.equal(term.includes('\u2028'), false);
    assert.equal(
      term.split('\n').some((ln) => /^::(?:error|stop-commands|warning|notice)::/.test(ln)),
      false,
      'Workflow commands must never start a terminal output line'
    );

    // 2. require-approval + fetch-pr-metadata fails closed (exit 2) on API error instead of using untrusted PR file
    const evFile = path.join(fx.workspaceDir, 'pr_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 7 } }));
    const prFile = path.join(fx.workspaceDir, 'untrusted_pr.json');
    fs.writeFileSync(
      prFile,
      JSON.stringify({ number: 7, title: 'REL-1 release', author: 'dev1', approvers: ['reviewer1'] })
    );
    const res = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => new Response('upstream error', { status: 500 }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': 'ghs_test_token_1234567890',
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_PR-METADATA-FILE': 'untrusted_pr.json',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(res.exitCode, 2, 'require-approval must fail closed when PR metadata fetch fails');
    assert.match(res.stderr, /PR metadata fetch failed/i);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('missing PR author fails SoD, truncated review pagination fails closed, and unreadable artifact directory fails closed', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    // 1. Missing prMetadata.author must never count approvers as independent under requireApproval
    const noAuthorAtt = buildReleaseAttestation({
      artifacts: [{ path: 'dist/app.js', sizeBytes: 10, sha256: 'a'.repeat(64) }],
      commitSha: 'abcdef1234567890',
      environment: 'production',
      prMetadata: { number: 12, title: 'REL-12', author: '', approvers: ['alice'] },
      releaseVersion: 'v1.2.3',
      requireApproval: true,
      timestampUtc: now.toISOString(),
    });
    assert.equal(noAuthorAtt.passed, false);
    assert.equal(noAuthorAtt.manifest.pullRequest.independentApprovers.length, 0);
    assert.ok(noAuthorAtt.violations.some((v) => v.ruleId === 'RL-004'));

    // 2. PR review pagination exceeding GITHUB_API_MAX_PAGES (10) fails closed (exit 2)
    const evFile = path.join(fx.workspaceDir, 'pr_ev_many.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 19 } }));
    const manyPageRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async (url) => {
        if (String(url).includes('/reviews')) {
          const m = String(url).match(/page=(\d+)/);
          const nextPage = m ? Number(m[1]) + 1 : 2;
          return new Response(
            JSON.stringify([{ user: { login: `rev${nextPage}` }, state: 'APPROVED' }]),
            {
              status: 200,
              headers: {
                'Content-Type': 'application/json',
                Link: `<https://api.github.com/repos/lhphong09t2/demo-repo/pulls/19/reviews?per_page=100&page=${nextPage}>; rel="next"`,
              },
            }
          );
        }
        return new Response(
          JSON.stringify({ title: 'REL-19', body: '', user: { login: 'author1' } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': 'ghs_test_token_1234567890',
        'INPUT_FETCH-PR-METADATA': 'true',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(manyPageRes.exitCode, 2);
    assert.equal(manyPageRes.outputs.passed, 'false');
    assert.match(manyPageRes.stderr, /pagination/i);

    // 3. Unreadable subdirectory inside artifacts-path sets truncated/truncatedByErrors and exits 2
    if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
      const artDir = path.join(fx.workspaceDir, 'art_with_unreadable');
      const secretSub = path.join(artDir, 'locked_dir');
      fs.mkdirSync(secretSub, { recursive: true });
      fs.writeFileSync(path.join(artDir, 'ok.bin'), 'ok');
      fs.chmodSync(secretSub, 0o000);
      try {
        const hashRes = await hashReleaseArtifacts(artDir, { maxFiles: 25 });
        assert.equal(hashRes.truncated, true);
        assert.equal(hashRes.truncatedByErrors, true);
        const actRes = await runReleaseLedgerAction({
          cwd: fx.workspaceDir,
          nowDate: now,
          env: {
            GITHUB_WORKSPACE: fx.workspaceDir,
            'INPUT_ARTIFACTS-PATH': 'art_with_unreadable',
            'INPUT_RELEASE-VERSION': 'v2.14.0',
            'INPUT_COMMIT-SHA': 'abcdef1234567890',
          },
        });
        assert.equal(actRes.exitCode, 2);
        assert.equal(actRes.outputs.passed, 'false');
        assert.match(actRes.stderr, /unreadable/i);
      } finally {
        fs.chmodSync(secretSub, 0o755);
      }
    }
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('verifyOfflineLicense fails closed with INVALID_CLOCK when nowDate is NaN', () => {
  const fx = buildFixtures();
  try {
    const res = verifyOfflineLicense(fx.teamLic, {
      publicKey: fx.publicKey,
      nowDate: new Date(Number.NaN),
    });
    assert.equal(res.valid, false);
    assert.equal(res.status, 'INVALID_CLOCK');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pre-serialization/pre-signing secret scrubbing, percent-bearing error paths, BiDi stripping, and JWK signing-key-file masking', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    // 1. JSON-special secret (quotes + backslash) in env token never leaks into manifest-out or sarif-file
    const quoteSec = 'gh_custom_"quote"\\slash_998877';
    const quoteCommits = path.join(fx.workspaceDir, 'quote_commits.json');
    fs.writeFileSync(
      quoteCommits,
      JSON.stringify([{ sha: 'abcdef1234567890', message: `PAY-101 leak ${quoteSec}`, author: 'dev' }])
    );
    const quoteBase = path.join(fx.workspaceDir, 'quote_baseline.json');
    fs.writeFileSync(
      quoteBase,
      JSON.stringify({ artifacts: [{ path: `dist/file-${quoteSec}.bin`, sha256: '0'.repeat(64) }] })
    );
    const quoteRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_GITHUB-TOKEN': quoteSec,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'quote_commits.json',
        'INPUT_BASELINE-MANIFEST': 'quote_baseline.json',
        'INPUT_MANIFEST-OUT': 'out/quote_manifest.json',
        'INPUT_SARIF-FILE': 'out/quote.sarif',
      },
    });
    assert.equal(quoteRes.exitCode, 1);
    const quoteManRaw = fs.readFileSync(path.join(fx.workspaceDir, 'out/quote_manifest.json'), 'utf8');
    const quoteSarifRaw = fs.readFileSync(path.join(fx.workspaceDir, 'out/quote.sarif'), 'utf8');
    const quoteMan = JSON.parse(quoteManRaw);
    const quoteSarif = JSON.parse(quoteSarifRaw);
    assert.equal(quoteSarif.version, '2.1.0');
    assert.ok(quoteMan.secretsScrubbedCount >= 1);
    assert.ok(quoteMan.violations.some((v) => v.ruleId === 'RL-005'));
    const quoteEscaped = JSON.stringify(quoteSec).slice(1, -1);
    for (const surface of [quoteManRaw, quoteSarifRaw, stripAddMaskLines(quoteRes.stdout), quoteRes.stderr]) {
      assert.equal(surface.includes(quoteSec), false, 'Raw JSON-special secret must never leak');
      assert.equal(surface.includes(quoteEscaped), false, 'JSON-escaped secret must never leak');
      assert.equal(surface.includes('slash_998877'), false, 'Secret tail must never leak');
    }

    // 2. Opaque env token scrubbed BEFORE canonical hashing and Ed25519 signing -> digest & signature stay valid!
    const opaqueSec = 'corp_opaque_tok_abcdef987654';
    const opaqueCommits = path.join(fx.workspaceDir, 'opaque_commits.json');
    fs.writeFileSync(
      opaqueCommits,
      JSON.stringify([{ sha: 'abcdef1234567890', message: `PAY-102 token ${opaqueSec}`, author: 'dev' }])
    );
    const sigRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_GITHUB-TOKEN': opaqueSec,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'opaque_commits.json',
        'INPUT_SIGNING-KEY-FILE': fx.orgSignPrivPath,
        'INPUT_MANIFEST-OUT': 'out/opaque_signed.json',
      },
    });
    assert.equal(sigRes.exitCode, 1);
    const writtenSignedRaw = fs.readFileSync(path.join(fx.workspaceDir, 'out/opaque_signed.json'), 'utf8');
    assert.equal(writtenSignedRaw.includes(opaqueSec), false);
    const writtenSigned = JSON.parse(writtenSignedRaw);
    assert.ok(writtenSigned.secretsScrubbedCount >= 1);
    const unsignedClone = { ...writtenSigned };
    delete unsignedClone.manifest_sha256;
    delete unsignedClone.attestationSignature;
    const recomputedUnsigned = canonicalJsonStringify(unsignedClone);
    const recomputedSha = crypto.createHash('sha256').update(recomputedUnsigned, 'utf8').digest('hex');
    assert.equal(recomputedSha, writtenSigned.manifest_sha256, 'Written manifest_sha256 must match unsigned canonical JSON');
    assert.equal(writtenSigned.attestationSignature.manifestSha256, recomputedSha);
    const sigVerified = crypto.verify(
      null,
      Buffer.from(recomputedUnsigned, 'utf8'),
      fx.orgSignKp.publicKey,
      fromBase64Url(writtenSigned.attestationSignature.signatureBase64Url)
    );
    assert.equal(sigVerified, true, 'Ed25519 signature must verify cleanly on written scrubbed manifest');

    // 3. Percent-bearing secret scrubbed BEFORE escapeWorkflowData encodes % -> %25 on error path
    const pctSec = 'corp_pct_%25_tok_555666';
    const pctRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_GITHUB-TOKEN': pctSec,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_MAX-FILES': pctSec,
      },
    });
    assert.equal(pctRes.exitCode, 2);
    assert.ok(
      pctRes.stdout.includes('::add-mask::corp_pct_%2525_tok_555666'),
      '::add-mask:: must escape % to %25 via escapeWorkflowData'
    );
    assert.equal(pctRes.stdout.includes(`::add-mask::${pctSec}\n`), false);
    assert.equal(pctRes.stderr.includes(pctSec), false);
    assert.equal(pctRes.stderr.includes('corp_pct_%2525_tok_555666'), false);
    assert.equal(pctRes.stderr.includes('555666'), false);

    // 4. Unicode BiDi override/isolate controls stripped across ALL outputs
    const bidiDir = path.join(fx.workspaceDir, 'bidi_dist');
    fs.mkdirSync(bidiDir);
    const rlo = '\u202E';
    const lri = '\u2066';
    fs.writeFileSync(path.join(bidiDir, `invoice-${rlo}gpj.exe`), 'bidi-payload');
    const bidiCommits = path.join(fx.workspaceDir, 'bidi_commits.json');
    fs.writeFileSync(
      bidiCommits,
      JSON.stringify([{ sha: 'abcdef1234567890', message: `PAY-200 ${rlo}txt.exe ${lri}note`, author: `dev${rlo}` }])
    );
    const bidiSummary = path.join(fx.tmp, 'bidi_summary.md');
    const bidiRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: bidiSummary,
        'INPUT_ARTIFACTS-PATH': 'bidi_dist',
        'INPUT_RELEASE-VERSION': `v2.14.0${rlo}`,
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'bidi_commits.json',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_MANIFEST-OUT': 'out/bidi_manifest.json',
        'INPUT_MARKDOWN-OUT': 'out/bidi_pack.md',
        'INPUT_SARIF-FILE': 'out/bidi.sarif',
      },
    });
    assert.equal(bidiRes.exitCode, 1);
    const bidiSurfaces = [
      bidiRes.stdout,
      bidiRes.stderr,
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi_manifest.json'), 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi_pack.md'), 'utf8'),
      fs.readFileSync(bidiSummary, 'utf8'),
      fs.readFileSync(path.join(fx.workspaceDir, 'out/bidi.sarif'), 'utf8'),
      escapeMarkdownCell(`x${rlo}y${lri}z`),
      escapeHtmlMarkdown(`x${rlo}y${lri}z`),
      sanitizeSarifUri(`dir/${rlo}file.exe`),
    ];
    for (const s of bidiSurfaces) {
      assert.equal(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/.test(s), false, 'BiDi control leaked into output');
    }

    // 5. JWK JSON signing-key-file signs cleanly AND masks private scalar 'd'
    const jwkPriv = fx.orgSignKp.privateKey.export({ format: 'jwk' });
    const jwkPath = path.join(fx.runnerTempDir, 'org-sign-ed25519.jwk.json');
    fs.writeFileSync(jwkPath, JSON.stringify(jwkPriv, null, 2));
    const jwkCommits = path.join(fx.workspaceDir, 'jwk_commits.json');
    fs.writeFileSync(
      jwkCommits,
      JSON.stringify([{ sha: 'abcdef1234567890', message: `PAY-301 check ${jwkPriv.d}`, author: 'dev' }])
    );
    const jwkRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.runnerTempDir,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'jwk_commits.json',
        'INPUT_SIGNING-KEY-FILE': jwkPath,
        'INPUT_MANIFEST-OUT': 'out/jwk_signed.json',
      },
    });
    assert.equal(jwkRes.exitCode, 1, 'Commit containing JWK scalar d triggers RL-005 while still signing cleanly');
    assert.ok(jwkRes.stdout.includes(`::add-mask::${jwkPriv.d}`), 'JWK private scalar d must be masked via ::add-mask::');
    const jwkManRaw = fs.readFileSync(path.join(fx.workspaceDir, 'out/jwk_signed.json'), 'utf8');
    assert.equal(jwkManRaw.includes(jwkPriv.d), false, 'JWK private scalar d must never leak into manifest');
    assert.equal(stripAddMaskLines(jwkRes.stdout).includes(jwkPriv.d), false, 'JWK scalar d must never leak to stdout');
    const jwkMan = JSON.parse(jwkManRaw);
    assert.equal(jwkMan.attestationSignature.algorithm, 'Ed25519');
    const jwkUnsigned = { ...jwkMan };
    delete jwkUnsigned.manifest_sha256;
    delete jwkUnsigned.attestationSignature;
    const jwkUnsignedStr = canonicalJsonStringify(jwkUnsigned);
    assert.equal(
      crypto.verify(
        null,
        Buffer.from(jwkUnsignedStr, 'utf8'),
        fx.orgSignKp.publicKey,
        fromBase64Url(jwkMan.attestationSignature.signatureBase64Url)
      ),
      true,
      'JWK-signed manifest must verify cleanly against Ed25519 public key'
    );
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Rule precision (RL-003 standards denylist, RL-004 PR review freshness/CHANGES_REQUESTED/object approvers, RL-005 benign prose, RL-006 extra artifacts) and skipped symlink visibility', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    // 1. RL-005 benign corporate commits pass with 0 false positives and preserve Jira keys
    const benignMessages = [
      'design-tokens: PAY-420 Update dark mode palette',
      'passwordless: Enable WebAuthn passkeys (PAY-421)',
      'tokenizer: Upgrade BPE vocabulary (PAY-422)',
      'Password: Required for legacy endpoints (PAY-423)',
      'Secrets: Managed via AWS KMS (PAY-424)',
      'Token: OAuth2 PKCE refresh flow (PAY-425)',
      'docs: PAY-426 Support Bearer OAuth2.0 and RFC-6750',
      'fix: PAY-427 Basic Base64Url encoding helper',
      'Password: Required',
      'Secrets: Managed',
      'Token: OAuth2',
    ];
    for (const msg of benignMessages) {
      const r = redactReleaseText(msg);
      assert.equal(r.redactionCount, 0, `False positive on benign commit: "${msg}"`);
      assert.equal(r.redactedText, msg);
    }
    const benignCommitsPath = path.join(fx.workspaceDir, 'benign_commits.json');
    fs.writeFileSync(
      benignCommitsPath,
      JSON.stringify(
        benignMessages.slice(0, 8).map((message, idx) => ({
          sha: `abcdef123456789${idx}`,
          message,
          author: 'eng',
        }))
      )
    );
    const benignRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'benign_commits.json',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
      },
    });
    assert.equal(benignRes.exitCode, 0, benignRes.stderr || benignRes.stdout);
    assert.equal(
      benignRes.outputs.tickets,
      'PAY-420,PAY-421,PAY-422,PAY-423,PAY-424,PAY-425,PAY-426,PAY-427',
      'Jira keys preserved and RFC-6750 excluded'
    );

    // Real KV/Bearer/Basic credentials still trigger RL-005
    assert.ok(redactReleaseText('api_key: x9a8b7c6d5e4f321').redactionCount >= 1);
    assert.ok(redactReleaseText('db_password=s3cr3tP@ss!99').redactionCount >= 1);
    assert.ok(redactReleaseText('Bearer tok_live_9f8e7d6c5b4a3210xyz').redactionCount >= 1);
    assert.ok(redactReleaseText(`Basic ${Buffer.from('admin:s3cr3t').toString('base64')}`).redactionCount >= 1);

    // 2. RL-003 technical standards denylist rejects SHA-256, UTF-8, ISO-27001, TLS-1.3, RFC-6750, CVE-2026-1234, HTTP-2
    assert.deepEqual(
      extractTicketKeys('chore: enforce SHA-256, UTF-8, ISO-27001, TLS-1.3, RFC-6750, CVE-2026-1234, HTTP-2, RL-005'),
      []
    );
    const stdCommits = path.join(fx.workspaceDir, 'std_commits.json');
    fs.writeFileSync(
      stdCommits,
      JSON.stringify([{ sha: 'abcdef1234567890', message: 'chore: enforce SHA-256 and UTF-8 for ISO-27001 / TLS-1.3', author: 'dev' }])
    );
    const stdRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_COMMITS-FILE': 'std_commits.json',
        'INPUT_REQUIRE-TICKET-LINK': 'true',
      },
    });
    assert.equal(stdRes.exitCode, 1);
    assert.ok(stdRes.attestation.violations.some((v) => v.ruleId === 'RL-003'));

    // 3. RL-004: case-insensitive reviewer state, unresolved CHANGES_REQUESTED, stale commit_id, malformed API payloads
    const evFile = path.join(fx.tmp, 'rl004_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 88 } }));
    const apiTok = ['gh', 's_', 'R'.repeat(32)].join('');

    const runPrMock = (prPayload, reviewsPayload) =>
      runReleaseLedgerAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        fetchImpl: async (url) =>
          new Response(JSON.stringify(String(url).includes('/reviews') ? reviewsPayload : prPayload), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          GITHUB_REPOSITORY: 'lhphong09t2/demo-repo',
          GITHUB_EVENT_PATH: evFile,
          'INPUT_GITHUB-TOKEN': apiTok,
          'INPUT_FETCH-PR-METADATA': 'true',
          'INPUT_REQUIRE-APPROVAL': 'true',
          'INPUT_ARTIFACTS-PATH': 'dist',
          'INPUT_RELEASE-VERSION': 'v2.14.0',
          'INPUT_COMMIT-SHA': 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        },
      });

    // 3a. Case-insensitive override: Bob APPROVED then bob CHANGES_REQUESTED -> FAIL RL-004
    const caseRes = await runPrMock(
      { title: 'PAY-1', user: { login: 'alice' }, head: { sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' } },
      [
        { user: { login: 'Bob' }, state: 'APPROVED', commit_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
        { user: { login: 'bob' }, state: 'CHANGES_REQUESTED', commit_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
      ]
    );
    assert.equal(caseRes.exitCode, 1);
    assert.ok(caseRes.attestation.violations.some((v) => v.ruleId === 'RL-004'));

    // 3b. Unresolved CHANGES_REQUESTED from sec-lead blocks even with fresh bob approval
    const crRes = await runPrMock(
      { title: 'PAY-1', user: { login: 'alice' }, head: { sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' } },
      [
        { user: { login: 'bob' }, state: 'APPROVED', commit_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
        { user: { login: 'sec-lead' }, state: 'CHANGES_REQUESTED', commit_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' },
      ]
    );
    assert.equal(crRes.exitCode, 1);
    assert.ok(crRes.attestation.violations.some((v) => v.ruleId === 'RL-004' && v.message.includes('CHANGES_REQUESTED')));

    // 3c. Stale approval on older commit_id fails RL-004
    const staleRes = await runPrMock(
      { title: 'PAY-1', user: { login: 'alice' }, head: { sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' } },
      [{ user: { login: 'bob' }, state: 'APPROVED', commit_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }]
    );
    assert.equal(staleRes.exitCode, 1);
    assert.ok(staleRes.attestation.violations.some((v) => v.ruleId === 'RL-004' && /stale/i.test(v.message)));

    // 3d. Fresh approval on matching head SHA passes RL-004
    const freshRes = await runPrMock(
      { title: 'PAY-1', user: { login: 'alice' }, head: { sha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' } },
      [{ user: { login: 'bob' }, state: 'APPROVED', commit_id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' }]
    );
    assert.equal(freshRes.exitCode, 0, freshRes.stderr || freshRes.stdout);

    // 3e. Non-object PR / non-array reviews fail closed (exit 2)
    const badPrPayload = await runPrMock(['not-an-object'], []);
    assert.equal(badPrPayload.exitCode, 2);
    const badRevPayload = await runPrMock(
      { title: 'PAY-1', user: { login: 'alice' } },
      { unexpected: 'object-not-array' }
    );
    assert.equal(badRevPayload.exitCode, 2);

    // 3f. Object-shaped approvers [{ login: 'alice' }] never bypass SoD as '[object Object]' & invalid number -> null
    const selfObjAtt = buildReleaseAttestation({
      artifacts: [{ path: 'a.bin', sha256: '0'.repeat(64), sizeBytes: 4 }],
      commitSha: 'abcdef1234567890',
      releaseVersion: 'v2.14.0',
      requireApproval: true,
      prMetadata: { number: null, title: 'PAY-1', author: 'alice', approvers: [{ login: 'alice' }] },
      timestampUtc: now.toISOString(),
    });
    assert.equal(selfObjAtt.passed, false);
    assert.deepEqual(selfObjAtt.prMeta.approvers, ['alice']);
    assert.deepEqual(selfObjAtt.prMeta.independentApprovers, []);
    assert.equal(selfObjAtt.prMeta.number, null);
    for (const badNum of ['', false, 0, -5]) {
      const att = buildReleaseAttestation({
        artifacts: [{ path: 'a.bin', sha256: '0'.repeat(64), sizeBytes: 4 }],
        commitSha: 'abcdef1234567890',
        releaseVersion: 'v2.14.0',
        prMetadata: { number: badNum, title: 'PAY-1', author: 'alice', approvers: [{ login: 'bob' }] },
        timestampUtc: now.toISOString(),
      });
      assert.equal(att.prMeta.number, null, `PR number ${JSON.stringify(badNum)} must normalize to null`);
    }

    // 4. RL-006 fails closed on unexpected extra artifacts absent from baseline-manifest
    const baseDir = path.join(fx.workspaceDir, 'rl006_dir');
    fs.mkdirSync(baseDir);
    fs.writeFileSync(path.join(baseDir, 'app.tar.gz'), 'known-release-bytes');
    const initBase = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'rl006_dir',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_MANIFEST-OUT': 'out/rl006_base.json',
      },
    });
    assert.equal(initBase.exitCode, 0);
    fs.writeFileSync(path.join(baseDir, 'unexpected-extra.bin'), 'injected-bytes');
    const extraRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'rl006_dir',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_BASELINE-MANIFEST': 'out/rl006_base.json',
      },
    });
    assert.equal(extraRes.exitCode, 1);
    assert.equal(extraRes.attestation.baselineSummary.added, 1);
    assert.ok(extraRes.attestation.violations.some((v) => v.ruleId === 'RL-006' && v.target === 'unexpected-extra.bin'));

    // 5. Skipped symlinks inside artifacts-path recorded in manifest.skippedEntries, stdout Notices, and ::warning::
    const symVisDir = path.join(fx.workspaceDir, 'sym_vis_dir');
    fs.mkdirSync(symVisDir);
    fs.writeFileSync(path.join(symVisDir, 'ok.bin'), 'regular-bytes');
    fs.symlinkSync(path.join(symVisDir, 'ok.bin'), path.join(symVisDir, 'link.bin'));
    const symVisRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'sym_vis_dir',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_MANIFEST-OUT': 'out/sym_vis_manifest.json',
      },
    });
    assert.equal(symVisRes.exitCode, 0);
    const symVisMan = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/sym_vis_manifest.json'), 'utf8'));
    assert.deepEqual(symVisMan.skippedEntries, ['symlink:link.bin']);
    assert.match(symVisRes.stdout, /Notices:/);
    assert.match(symVisRes.stdout, /Skipped symbolic link inside artifacts-path: "link\.bin"/);
    assert.match(symVisRes.stdout, /::warning title=ReleaseLedger ScanNotice::Skipped symbolic link/);

    // 5b. Non-regular FIFO entry inside artifacts-path recorded in skippedEntries, Notices, and ::warning::
    if (process.platform !== 'win32') {
      const fifoPath = path.join(symVisDir, 'pipe.fifo');
      const mk = spawnSync('mkfifo', [fifoPath], { encoding: 'utf8' });
      if (mk.status === 0) {
        const fifoRes = await runReleaseLedgerAction({
          cwd: fx.workspaceDir,
          nowDate: now,
          env: {
            GITHUB_WORKSPACE: fx.workspaceDir,
            'INPUT_ARTIFACTS-PATH': 'sym_vis_dir',
            'INPUT_RELEASE-VERSION': 'v2.14.0',
            'INPUT_COMMIT-SHA': 'abcdef1234567890',
            'INPUT_MANIFEST-OUT': 'out/fifo_vis_manifest.json',
          },
        });
        assert.equal(fifoRes.exitCode, 0);
        const fifoMan = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/fifo_vis_manifest.json'), 'utf8'));
        assert.ok(fifoMan.skippedEntries.includes('fifo:pipe.fifo'));
        assert.match(fifoRes.stdout, /Skipped non-regular fifo entry inside artifacts-path: "pipe\.fifo"/);
        assert.match(fifoRes.stdout, /::warning title=ReleaseLedger ScanNotice::Skipped non-regular fifo entry/);
      }
    }
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('License engine & runner hardening: maxSeats, strict claims/dates/clock, direct-object guards, polar_cache_lease refusal, publicKeyPem, REVCLAMP_LICENSE_KEY, SAFE_REPO_RE, Team 2500 cap, and strict policy-file audit trail', async () => {
  const fx = buildFixtures();
  const now = new Date('2026-12-25T14:00:00Z');
  try {
    const pubPem = fx.publicKey.export({ type: 'spki', format: 'pem' }).toString();

    // 1. maxSeats upper bounds (100 team, 1000 enterprise) -> INVALID_SEATS
    const overTeam = signOfflineLicense({ ...fx.teamLic, seats: 101 }, fx.privateKey);
    const overTeamCheck = verifyOfflineLicense(overTeam, { publicKey: fx.publicKey, nowDate: now });
    assert.equal(overTeamCheck.valid, false);
    assert.equal(overTeamCheck.status, 'INVALID_SEATS');

    const overEnt = signOfflineLicense({ ...fx.teamLic, plan: 'enterprise', seats: 1001 }, fx.privateKey);
    const overEntCheck = verifyOfflineLicense(overEnt, { publicKey: fx.publicKey, nowDate: now });
    assert.equal(overEntCheck.valid, false);
    assert.equal(overEntCheck.status, 'INVALID_SEATS');

    // 2. Non-empty trimmed string enforcement in signOfflineLicense & verifyOfflineLicense
    assert.throws(() => signOfflineLicense({ ...fx.teamLic, org: undefined }, fx.privateKey));
    assert.throws(() => signOfflineLicense({ ...fx.teamLic, licenseId: '   ' }, fx.privateKey));
    assert.equal(
      verifyOfflineLicense({ ...fx.teamLic, org: '   ' }, { publicKey: fx.publicKey, nowDate: now }).status,
      'MISSING_CLAIMS'
    );
    assert.equal(
      verifyOfflineLicense({ ...fx.teamLic, licenseId: 123 }, { publicKey: fx.publicKey, nowDate: now }).status,
      'MISSING_CLAIMS'
    );

    // 3. Defined non-Date nowDate fails closed (INVALID_CLOCK / exit 2)
    assert.equal(verifyOfflineLicense(fx.teamLic, { publicKey: fx.publicKey, nowDate: 'not-a-date' }).status, 'INVALID_CLOCK');
    assert.equal(verifyOfflineLicense(fx.teamLic, { publicKey: fx.publicKey, nowDate: null }).status, 'INVALID_CLOCK');
    const badRunnerClock = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: 'not-a-date',
      env: { GITHUB_WORKSPACE: fx.workspaceDir, 'INPUT_ARTIFACTS-PATH': 'dist' },
    });
    assert.equal(badRunnerClock.exitCode, 2);

    // 4. Strict ISO-8601 UTC/offset parsing rejects calendar rollovers & non-ISO dates
    assert.equal(Number.isNaN(parseStrictIsoUtcMs('2027-02-30T00:00:00Z')), true);
    assert.equal(Number.isNaN(parseStrictIsoUtcMs('Dec 31 2027')), true);
    assert.equal(Number.isFinite(parseStrictIsoUtcMs('2027-12-11T00:00:00Z')), true);
    assert.equal(Number.isFinite(parseStrictIsoUtcMs('2027-12-11T02:00:00+02:00')), true);
    assert.equal(
      verifyOfflineLicense({ ...fx.teamLic, expiresAt: '2027-02-30T00:00:00Z' }, { publicKey: fx.publicKey, nowDate: now }).status,
      'INVALID_DATES'
    );

    // 5. Direct object prototype-key & nesting depth > 16 validation
    const protoObj = { ...fx.teamLic };
    Object.defineProperty(protoObj, 'constructor', { value: { prototype: {} }, enumerable: true });
    assert.equal(verifyOfflineLicense(protoObj, { publicKey: fx.publicKey, nowDate: now }).status, 'MALFORMED_LICENSE');
    let deepObj = { leaf: true };
    for (let i = 0; i < 20; i += 1) deepObj = { child: deepObj };
    assert.equal(
      verifyOfflineLicense({ ...fx.teamLic, extra: deepObj }, { publicKey: fx.publicKey, nowDate: now }).status,
      'MALFORMED_LICENSE'
    );

    // 6. Explicit OFFLINE_PLAN_NOT_ALLOWED for polar_cache_lease / monthly / online / team_monthly / starter + MALFORMED_JSON guidance
    for (const disallowed of [
      { ...fx.teamLic, kind: 'polar_cache_lease' },
      { ...fx.teamLic, billingCadence: 'monthly' },
      { ...fx.teamLic, licenseMode: 'online' },
      { ...fx.teamLic, plan: 'team_monthly' },
      { ...fx.teamLic, plan: 'starter' },
    ]) {
      const check = verifyOfflineLicense(disallowed, { publicKey: fx.publicKey, nowDate: now });
      assert.equal(check.valid, false);
      assert.equal(check.status, 'OFFLINE_PLAN_NOT_ALLOWED');
      assert.ok(check.error.includes('https://releaseledger-cli.revclamp.com/#pricing'));
    }
    const rawPolarCheck = verifyOfflineLicense('RLPRO-ABCD-1234-EFGH-5678', { publicKey: fx.publicKey, nowDate: now });
    assert.equal(rawPolarCheck.status, 'MALFORMED_JSON');
    assert.ok(rawPolarCheck.error.includes('releaseledger-pro license activate'));
    assert.ok(rawPolarCheck.error.includes('https://releaseledger-cli.revclamp.com/#pricing'));

    // 7. options.publicKeyPem parity & EXPIRED canonical pricing URL + cleanClaims
    const pemOk = verifyOfflineLicense(fx.teamLic, { publicKeyPem: pubPem, nowDate: now });
    assert.equal(pemOk.valid, true);
    const expiredCheck = verifyOfflineLicense(fx.teamLic, { publicKeyPem: pubPem, nowDate: new Date('2029-01-01T00:00:00Z') });
    assert.equal(expiredCheck.status, 'EXPIRED');
    assert.ok(expiredCheck.error.includes('https://releaseledger-cli.revclamp.com/#pricing'));
    assert.equal(expiredCheck.claims.org, 'Acme Release Engineering');
    assert.equal(expiredCheck.claims.signature, undefined);

    // 8. REVCLAMP_LICENSE_KEY accepted & masked (and invalid value fails closed instead of silently falling back to Free)
    const revclampOk = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKeyPem: pubPem,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(revclampOk.exitCode, 0, revclampOk.stderr || revclampOk.stdout);
    assert.equal(revclampOk.outputs.tier, 'team');
    assert.ok(revclampOk.stdout.includes(`::add-mask::${fx.teamLic.signature}`));

    const revclampBad = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAMP_LICENSE_KEY: 'INVALID_LICENSE_CANARY_9988',
        'INPUT_ARTIFACTS-PATH': 'dist',
      },
    });
    assert.equal(revclampBad.exitCode, 2);
    assert.ok(revclampBad.stdout.includes('::add-mask::INVALID_LICENSE_CANARY_9988'));

    // 9. SAFE_REPO_RE rejects '.' and '..' segments before outbound fetch
    let fetchCalls = 0;
    const evFile = path.join(fx.tmp, 'repo_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 42 } }));
    for (const badRepo of ['../admin', './admin', 'org/..', 'org/.']) {
      const r = await runReleaseLedgerAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        fetchImpl: async () => {
          fetchCalls += 1;
          throw new Error('SHOULD_NOT_FETCH');
        },
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          GITHUB_REPOSITORY: badRepo,
          GITHUB_EVENT_PATH: evFile,
          'INPUT_GITHUB-TOKEN': ['gh', 's_', 'T'.repeat(32)].join(''),
          'INPUT_FETCH-PR-METADATA': 'true',
          'INPUT_POST-PR-COMMENT': 'true',
          'INPUT_ARTIFACTS-PATH': 'dist',
          'INPUT_RELEASE-VERSION': 'v2.14.0',
          'INPUT_COMMIT-SHA': 'abcdef1234567890',
        },
      });
      assert.equal(r.exitCode, 0);
    }
    assert.equal(fetchCalls, 0, 'Traversal GITHUB_REPOSITORY must trigger zero outbound API calls');

    // 10. Free explicit max-files cap includes pricing URL; Team Pro 2,500 cap directs to Enterprise (never "Increase max-files")
    const freeMaxRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_MAX-FILES': '30',
      },
    });
    assert.equal(freeMaxRes.exitCode, 2);
    assert.ok(freeMaxRes.stderr.includes('https://releaseledger-cli.revclamp.com/#pricing'));

    const teamOverDir = path.join(fx.workspaceDir, 'team_over_2500');
    fs.mkdirSync(teamOverDir);
    for (let i = 0; i < 2501; i += 1) {
      fs.writeFileSync(path.join(teamOverDir, `f_${String(i).padStart(4, '0')}.bin`), 'x');
    }
    const teamOverRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'team_over_2500',
        'INPUT_MAX-FILES': '3000',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
      },
    });
    assert.equal(teamOverRes.exitCode, 2);
    assert.equal(teamOverRes.stderr.includes('Increase max-files'), false, 'Team 2500 cap must never say Increase max-files');
    assert.match(teamOverRes.stderr, /Enterprise/i);
    assert.ok(teamOverRes.stderr.includes('5,000'));
    assert.ok(teamOverRes.stderr.includes('https://releaseledger-cli.revclamp.com/#pricing'));

    // 11. Strict policy-file validation & waiver audit trail (owner, reason, expiresAt, non-waivable RL-005/RL-007)
    const badPolicies = [
      ['pol_unknown_key.json', { waivedRules: ['RL-006'], unexpectedField: true }],
      ['pol_unknown_rule.json', { waivedRules: ['RL-999'] }],
      ['pol_rl005.json', { waivedRules: ['RL-005'] }],
      ['pol_rl007.json', { waivedRules: ['RL-007'] }],
      ['pol_bad_exp.json', { waivedRules: ['RL-006'], expiresAt: '2027-02-30T00:00:00Z' }],
    ];
    for (const [fname, obj] of badPolicies) {
      fs.writeFileSync(path.join(fx.workspaceDir, fname), JSON.stringify(obj));
      const r = await runReleaseLedgerAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        publicKey: fx.publicKey,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          REVCLAMP_LICENSE_KEY: fx.licJson,
          'INPUT_ARTIFACTS-PATH': 'dist',
          'INPUT_RELEASE-VERSION': 'v2.14.0',
          'INPUT_COMMIT-SHA': 'abcdef1234567890',
          'INPUT_POLICY-FILE': fname,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for invalid policy-file ${fname}`);
    }

    // Active audited waiver recorded in manifest and summary
    const auditedPol = path.join(fx.workspaceDir, 'audited_pol.json');
    fs.writeFileSync(
      auditedPol,
      JSON.stringify({
        waivedRules: ['RL-004'],
        owner: 'sec-lead@acme.example',
        reason: 'Emergency hotfix INC-404',
        expiresAt: '2027-06-01T00:00:00Z',
      })
    );
    const auditedSum = path.join(fx.tmp, 'audited_sum.md');
    const auditedRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: auditedSum,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_POLICY-FILE': 'audited_pol.json',
        'INPUT_MANIFEST-OUT': 'out/audited_manifest.json',
      },
    });
    assert.equal(auditedRes.exitCode, 0, auditedRes.stderr || auditedRes.stdout);
    const auditedMan = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/audited_manifest.json'), 'utf8'));
    assert.deepEqual(auditedMan.waivedRuleIds, ['RL-004']);
    assert.equal(auditedMan.waiversApplied[0].owner, 'sec-lead@acme.example');
    assert.equal(auditedMan.waiversApplied[0].expiresAt, '2027-06-01T00:00:00Z');
    const auditedSumText = fs.readFileSync(auditedSum, 'utf8');
    assert.ok(auditedSumText.includes('Waiver Audit Trail'));
    assert.ok(auditedSumText.includes('RL-004'));
    assert.ok(auditedSumText.includes('sec-lead@acme.example'));
    assert.ok(auditedSumText.includes('2027-06-01T00:00:00Z'));

    // Expired waiver is NOT applied and surfaces in expiredWaivers + warning notice
    const expiredPol = path.join(fx.workspaceDir, 'expired_pol.json');
    fs.writeFileSync(
      expiredPol,
      JSON.stringify({
        waivedRules: ['RL-004'],
        owner: 'sec-lead@acme.example',
        expiresAt: '2026-12-01T00:00:00Z',
      })
    );
    const expiredPolRes = await runReleaseLedgerAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAMP_LICENSE_KEY: fx.licJson,
        'INPUT_ARTIFACTS-PATH': 'dist',
        'INPUT_RELEASE-VERSION': 'v2.14.0',
        'INPUT_COMMIT-SHA': 'abcdef1234567890',
        'INPUT_REQUIRE-APPROVAL': 'true',
        'INPUT_POLICY-FILE': 'expired_pol.json',
      },
    });
    assert.equal(expiredPolRes.exitCode, 1);
    assert.equal(expiredPolRes.attestation.waivedCount, 0);
    assert.equal(expiredPolRes.attestation.expiredWaivers.length, 1);
    assert.match(expiredPolRes.stdout, /expired policy waiver/i);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});
