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
import {
  buildReleaseAttestation,
  canonicalJsonStringify,
  extractTicketKeys,
  formatSarif,
} from '../lib/attestation_engine.mjs';
import {
  DEFAULT_PUBLIC_KEY_SPKI_B64,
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
  assert.ok(readme.includes('https://tools.revclamp.com/release-attestation/'));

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
