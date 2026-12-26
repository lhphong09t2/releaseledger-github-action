/**
 * Deterministic SOC 2 CC8.1 Release Attestation Engine, Policy Gate (RL-001..RL-007),
 * Canonical Sorted-Key JSON Serializer, Markdown Pack, and SARIF v2.1.0 Formatter.
 *
 * Security & Determinism Invariants:
 * - Recursive sorted-key canonical JSON guarantees identical manifest_sha256 across OS/FS ordering.
 * - Zero-echo secret redaction applied to ALL commit titles, PR bodies, paths, and notes BEFORE output.
 * - Optional Pro Ed25519 org attestation signing never echoes private key bytes.
 */
import crypto from 'node:crypto';
import { normalizePrivateKeyObject, toBase64Url } from './license_engine.mjs';
import { redactReleaseText } from './secret_redactor.mjs';

export const ATTESTATION_SCHEMA_VERSION = 1;
const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const JIRA_TICKET_RE = /\b([A-Z][A-Z0-9]{1,9}-\d{1,7})\b/g;
const COMMIT_SHA_RE = /^[0-9a-f]{7,64}$/i;
const cmpCodeUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

export const POLICY_RULES = Object.freeze({
  'RL-001': {
    name: 'MissingReleaseArtifacts',
    control: 'SOC 2 CC8.1 / CC7.2',
    short: 'No release artifact files were hashed for this release attestation',
    help: 'Point artifacts-path to built release packages so SHA-256 digests are attested.',
  },
  'RL-002': {
    name: 'MissingReleaseMetadata',
    control: 'SOC 2 CC8.1',
    short: 'Release attestation is missing release version or valid commit SHA',
    help: 'Provide release-version (or Git tag) and a valid 7..64 hex commit-sha (GITHUB_SHA).',
  },
  'RL-003': {
    name: 'UnlinkedChangeCommits',
    control: 'SOC 2 CC8.1 / ISO A.8.32',
    short: 'One or more release commits lack a tracked Jira or change ticket key',
    help: 'Reference a tracked issue key (for example PROJ-123) in commit messages or PR title.',
  },
  'RL-004': {
    name: 'MissingIndependentApproval',
    control: 'SOC 2 CC8.1 / Segregation of Duties',
    short: 'Release PR lacks independent non-author reviewer approval',
    help: 'Require at least one approving reviewer distinct from the pull request author before deploy.',
  },
  'RL-005': {
    name: 'SecretScrubbedInReleaseMetadata',
    control: 'SOC 2 CC6.1',
    short: 'Sensitive secret material was detected and scrubbed from release notes or commit metadata',
    help: 'Rotate the exposed credential immediately and remove secrets from commit messages or PR descriptions.',
  },
  'RL-006': {
    name: 'ArtifactBaselineChecksumDrift',
    control: 'SOC 2 CC7.2 / Integrity',
    short: 'Release artifact SHA-256 digest drifted from baseline manifest or baseline artifact is missing',
    help: 'Verify build reproducibility or refresh the signed baseline attestation manifest intentionally.',
  },
  'RL-007': {
    name: 'ProLicenseRequiredForEnterpriseControl',
    control: 'Licensing Gate',
    short: 'Org Ed25519 attestation signing or waiver policy requires a Pro Team/Enterprise offline license',
    help: 'Provide a valid offline Ed25519 .lic via REVCLAVE_LICENSE_KEY or license-file.',
  },
});

/**
 * Recursively sorts all plain-object keys lexicographically for canonical deterministic JSON.
 */
export function canonicalSortValue(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalSortValue(item));
  }
  const out = {};
  const keys = Object.keys(value).sort();
  for (const k of keys) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (value[k] !== undefined) {
      out[k] = canonicalSortValue(value[k]);
    }
  }
  return out;
}

export function canonicalJsonStringify(obj) {
  return JSON.stringify(canonicalSortValue(obj), null, 2) + '\n';
}

export function sha256HexUtf8(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

export function extractTicketKeys(text) {
  const found = new Set();
  const s = String(text ?? '');
  JIRA_TICKET_RE.lastIndex = 0;
  let m;
  while ((m = JIRA_TICKET_RE.exec(s)) !== null) {
    found.add(m[1]);
  }
  return [...found].sort();
}

export function signCanonicalManifest(canonicalJson, privateKeyInput) {
  const keyObj = normalizePrivateKeyObject(privateKeyInput);
  const bytes = Buffer.from(canonicalJson, 'utf8');
  const sig = crypto.sign(null, bytes, keyObj);
  return {
    algorithm: 'Ed25519',
    manifestSha256: sha256HexUtf8(canonicalJson),
    signatureBase64Url: toBase64Url(sig),
  };
}

/**
 * Builds deterministic canonical release attestation manifest and evaluates CC8.1 policy gates RL-001..RL-007.
 */
export function buildReleaseAttestation(params) {
  const rawSecrets = new Set();
  const scrubbedRules = new Set();
  let totalScrubCount = 0;

  const scrubText = (input) => {
    const res = redactReleaseText(input);
    if (res.redactionCount > 0) {
      totalScrubCount += res.redactionCount;
      for (const r of res.matchedRules) scrubbedRules.add(r);
      for (const s of res.rawSecrets) rawSecrets.add(s);
    }
    return res.redactedText;
  };

  const releaseVersion = scrubText(String(params.releaseVersion || '').trim());
  const commitSha = scrubText(String(params.commitSha || '').trim());
  const environment = scrubText(String(params.environment || 'production').trim() || 'production');
  const repository = scrubText(String(params.repository || '').trim());
  const timestampUtc = params.timestampUtc || new Date().toISOString();

  // Normalize & scrub artifacts sorted strictly by POSIX path (locale-independent UTF-16 code units)
  const artifacts = [...(params.artifacts || [])]
    .map((a) => ({
      path: scrubText(a.path),
      sha256: String(a.sha256),
      sizeBytes: Number(a.sizeBytes),
    }))
    .sort((a, b) => cmpCodeUnits(a.path, b.path));

  // Normalize & scrub commits sorted by sha + message
  const ticketSet = new Set();
  const unlinkedCommits = [];
  const commits = [];
  for (const c of params.commits || []) {
    if (!c || typeof c !== 'object') continue;
    const sha = scrubText(String(c.sha || '').trim()).slice(0, 64);
    const message = scrubText(String(c.message || '').trim()).slice(0, 1000);
    const author = scrubText(String(c.author || '').trim()).slice(0, 128);
    const keys = extractTicketKeys(message);
    for (const k of keys) ticketSet.add(k);
    if (keys.length === 0) {
      unlinkedCommits.push(sha || message.slice(0, 40) || '(unnamed-commit)');
    }
    commits.push({ author, message, sha, tickets: keys });
  }
  commits.sort((a, b) => cmpCodeUnits(a.sha, b.sha) || cmpCodeUnits(a.message, b.message));

  // Normalize & scrub PR metadata
  let prMeta = null;
  if (params.prMetadata && typeof params.prMetadata === 'object') {
    const prTitle = scrubText(String(params.prMetadata.title || '').trim()).slice(0, 512);
    const prBody = scrubText(String(params.prMetadata.body || '').trim()).slice(0, 4000);
    const prAuthor = scrubText(String(params.prMetadata.author || '').trim()).slice(0, 128);
    const approvers = [
      ...new Set(
        (Array.isArray(params.prMetadata.approvers) ? params.prMetadata.approvers : [])
          .map((x) => scrubText(String(x || '').trim()).slice(0, 128))
          .filter(Boolean)
      ),
    ].sort();
    const prKeys = extractTicketKeys(`${prTitle}\n${prBody}`);
    for (const k of prKeys) ticketSet.add(k);
    const independentApprovers = approvers.filter(
      (rev) => !prAuthor || rev.toLowerCase() !== prAuthor.toLowerCase()
    );
    prMeta = {
      approvers,
      author: prAuthor,
      independentApprovers,
      number: Number.isInteger(Number(params.prMetadata.number)) ? Number(params.prMetadata.number) : null,
      tickets: prKeys,
      title: prTitle,
    };
  }

  const tickets = [...ticketSet].sort();

  // Evaluate deterministic CC8.1 policy rules (RL-001..RL-007)
  const waivedSet = new Set(
    Array.isArray(params.proPolicy?.waivedRules)
      ? params.proPolicy.waivedRules.map((r) => String(r).trim().toUpperCase())
      : []
  );

  const violations = [];
  let waivedCount = 0;

  const pushViolation = (ruleId, target, message) => {
    if (params.hasProLicense && waivedSet.has(ruleId) && ruleId !== 'RL-007') {
      waivedCount += 1;
      return;
    }
    const meta = POLICY_RULES[ruleId];
    violations.push({
      control: meta.control,
      message,
      ruleId,
      severity: 'error',
      target: target || 'release-attestation',
    });
  };

  if (artifacts.length === 0) {
    pushViolation('RL-001', 'artifacts-path', 'Zero release artifact files were hashed for attestation.');
  }

  if (!releaseVersion) {
    pushViolation('RL-002', 'release-version', 'Missing release-version (pass input release-version or tag ref).');
  }
  if (!commitSha || !COMMIT_SHA_RE.test(commitSha)) {
    pushViolation('RL-002', 'commit-sha', 'Missing or invalid commit-sha (expected 7..64 lowercase/hex commit SHA).');
  }

  if (params.requireTicketLink) {
    if (commits.length > 0 && unlinkedCommits.length > 0) {
      pushViolation(
        'RL-003',
        'commits',
        `${unlinkedCommits.length} of ${commits.length} commit(s) lack a Jira/change ticket key (expected pattern KEY-123).`
      );
    } else if (tickets.length === 0) {
      pushViolation(
        'RL-003',
        'tickets',
        'No Jira or change ticket keys (KEY-123) were found in commits or pull request metadata.'
      );
    }
  }

  if (params.requireApproval) {
    if (!prMeta) {
      pushViolation(
        'RL-004',
        'pr-approval',
        'Independent reviewer approval required (require-approval=true), but no PR metadata was supplied.'
      );
    } else if (prMeta.independentApprovers.length === 0) {
      const reason =
        prMeta.approvers.length > 0
          ? 'Pull request was self-approved by its author; independent reviewer approval is required.'
          : 'Pull request has zero approving reviewers; independent reviewer approval is required.';
      pushViolation('RL-004', `PR#${prMeta.number || 'unknown'}`, reason);
    }
  }

  // Baseline checksum comparison (RL-006) - scrub untrusted baseline path & sha256 before reporting
  let baselineSummary = null;
  if (params.baselineManifest && typeof params.baselineManifest === 'object') {
    const expectedList = Array.isArray(params.baselineManifest.artifacts) ? params.baselineManifest.artifacts : [];
    const actualMap = new Map(artifacts.map((a) => [a.path, a]));
    let matched = 0;
    let drifted = 0;
    let missing = 0;
    for (const exp of expectedList) {
      if (!exp || typeof exp.path !== 'string') continue;
      const safeExpPath = scrubText(exp.path);
      const safeExpSha = scrubText(String(exp.sha256 ?? ''));
      const act = actualMap.get(safeExpPath);
      if (!act) {
        missing += 1;
        pushViolation('RL-006', safeExpPath, `Baseline artifact "${safeExpPath}" is missing from current release tree.`);
      } else if (act.sha256 !== safeExpSha) {
        drifted += 1;
        pushViolation(
          'RL-006',
          safeExpPath,
          `Artifact "${safeExpPath}" SHA-256 drifted from baseline (expected ${safeExpSha.slice(0, 12)}..., observed ${act.sha256.slice(0, 12)}...).`
        );
      } else {
        matched += 1;
      }
    }
    baselineSummary = { drifted, expected: expectedList.length, matched, missing };
  }

  if (totalScrubCount > 0) {
    pushViolation(
      'RL-005',
      'release-metadata',
      `Detected and scrubbed ${totalScrubCount} secret(s) in release metadata (${[...scrubbedRules].sort(cmpCodeUnits).join(', ')}). Rotate exposed credentials.`
    );
  }

  if (params.proFeatureViolation) {
    pushViolation('RL-007', 'license', params.proFeatureViolation);
  }

  violations.sort((a, b) => cmpCodeUnits(a.ruleId, b.ruleId) || cmpCodeUnits(a.target, b.target));
  const passed = violations.length === 0;

  const unsignedManifest = canonicalSortValue({
    artifacts,
    baselineCheck: baselineSummary,
    commits,
    commitSha,
    complianceFramework: 'SOC 2 CC8.1 / ISO 27001 A.8.32',
    environment,
    gatePassed: passed,
    generator: 'revclamp-releaseledger-github-action',
    pullRequest: prMeta,
    releaseVersion,
    repository,
    schemaVersion: ATTESTATION_SCHEMA_VERSION,
    secretsScrubbedCount: totalScrubCount,
    tickets,
    timestampUtc,
    violations,
    waivedCount,
  });

  const unsignedCanonicalJson = canonicalJsonStringify(unsignedManifest);
  const manifestSha256 = sha256HexUtf8(unsignedCanonicalJson);

  let attestationSignature = null;
  if (params.signingPrivateKey) {
    attestationSignature = signCanonicalManifest(unsignedCanonicalJson, params.signingPrivateKey);
  }

  const finalManifest = canonicalSortValue({
    ...unsignedManifest,
    attestationSignature,
    manifest_sha256: manifestSha256,
  });

  return {
    manifest: finalManifest,
    canonicalJson: canonicalJsonStringify(finalManifest),
    manifestSha256,
    passed,
    artifacts,
    tickets,
    commits,
    prMeta,
    violations,
    waivedCount,
    totalScrubCount,
    baselineSummary,
    rawSecrets,
  };
}

function stableSarifFingerprint(v, manifestSha256) {
  return crypto
    .createHash('sha256')
    .update(`${v.ruleId}|${v.target}|${manifestSha256}`)
    .digest('hex')
    .slice(0, 32);
}

function sanitizeSarifUri(rawPath, fallback = 'workspace') {
  const scrubbed = redactReleaseText(String(rawPath ?? '')).redactedText;
  const cleaned = scrubbed
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const parts = cleaned.split('/').filter((seg) => seg && seg !== '.' && seg !== '..');
  return parts.join('/') || fallback;
}

function scrubSarifField(rawValue) {
  return redactReleaseText(String(rawValue ?? '')).redactedText.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}

export function formatSarif(attestation, toolVersion = '1.0.1') {
  const violations = Array.isArray(attestation?.violations) ? attestation.violations : [];
  const usedRuleIds = [...new Set(violations.map((v) => v.ruleId))].sort();
  const rules = usedRuleIds.map((ruleId) => {
    const safeRuleId = scrubSarifField(ruleId);
    const meta = Object.hasOwn(POLICY_RULES, ruleId)
      ? POLICY_RULES[ruleId]
      : {
          name: safeRuleId,
          control: 'SOC 2 CC8.1',
          short: `ReleaseLedger gate rule ${safeRuleId}`,
          help: 'Review release attestation compliance finding.',
        };
    return {
      id: safeRuleId,
      name: meta.name,
      shortDescription: { text: meta.short },
      help: { text: meta.help },
      properties: {
        tags: ['security', 'compliance', 'soc2-cc8.1', 'release-attestation'],
      },
    };
  });

  const results = violations.map((v) => {
    const safeRuleId = scrubSarifField(v.ruleId);
    const safeControl = scrubSarifField(v.control);
    const safeMsg = scrubSarifField(v.message);
    const safeTarget = sanitizeSarifUri(v.target || 'release-attestation.json', 'workspace');
    return {
      ruleId: safeRuleId,
      level: 'error',
      message: { text: `[${safeControl}] ${safeMsg}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: safeTarget,
            },
            region: {
              startLine: 1,
            },
          },
        },
      ],
      partialFingerprints: {
        releaseledgerV1: stableSarifFingerprint(v, attestation.manifestSha256),
      },
    };
  });

  return (
    JSON.stringify(
      {
        $schema: SARIF_SCHEMA,
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'RevClamp ReleaseLedger CI Gate',
                informationUri: 'https://tools.revclamp.com/release-attestation/',
                version: toolVersion,
                rules,
              },
            },
            results,
          },
        ],
      },
      null,
      2
    ) + '\n'
  );
}

export function formatTerminal(attestation, licenseBanner = '') {
  const m = attestation.manifest;
  const lines = [
    `RevClamp ReleaseLedger CI Gate: ${attestation.passed ? 'PASS' : 'FAIL'}`,
    `Release:  ${m.releaseVersion || '(unset)'} | commit=${m.commitSha || '(unset)'} | env=${m.environment}`,
    `Manifest: sha256=${attestation.manifestSha256} (${m.artifacts.length} artifact(s), ${m.tickets.length} ticket(s))`,
    `Policy:   ${m.violations.length} violation(s) | ${m.waivedCount} waived | ${m.secretsScrubbedCount} secret(s) scrubbed`,
  ];
  if (licenseBanner) {
    lines.push(`License:  ${licenseBanner}`);
  }
  if (m.violations.length > 0) {
    lines.push('');
    lines.push('Policy Violations:');
    for (const v of m.violations) {
      lines.push(`  - [${v.ruleId}] (${v.control}) ${v.target}: ${v.message}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}
