/**
 * Deterministic SOC 2 CC8.1 Release Attestation Engine, Policy Gate (RL-001..RL-007),
 * Canonical Sorted-Key JSON Serializer, Markdown Pack, and SARIF v2.1.0 Formatter.
 *
 * Security & Determinism Invariants:
 * - Recursive sorted-key canonical JSON guarantees identical manifest_sha256 across OS/FS ordering.
 * - Zero-echo secret redaction and BiDi stripping applied to ALL untrusted fields BEFORE canonical
 *   serialization, SHA-256 hashing, and optional Ed25519 signing.
 * - Optional Pro Ed25519 org attestation signing never echoes private key bytes.
 */
import crypto from 'node:crypto';
import { normalizePrivateKeyObject, parseStrictIsoUtcMs, toBase64Url } from './license_engine.mjs';
import {
  hasPathTraversalSegment,
  redactReleaseText,
  safePercentDecodeBounded,
  stripBidiControls,
  stripControlAndSurrogates,
  stripInvisibleUnicode,
} from './secret_redactor.mjs';

export { hasPathTraversalSegment };

export const ATTESTATION_SCHEMA_VERSION = 1;
export const OWASP_FORMULA_RE =
  /^[\s\p{Cf}\u0000-\u001F\u007F-\u009F\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]*[=+\-@|\t\r\n\u2212\uFE62\uFE63\uFE66\uFE6B\uFF1D\uFF0B\uFF0D\uFF20\uFF5C]/u;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_INFO_URI = 'https://releaseledger-cli.revclamp.com/';
const JIRA_TICKET_RE = /\b([A-Z][A-Z0-9]{1,9}-\d{1,7})\b/g;
const COMMIT_SHA_RE = /^[0-9a-f]{7,64}$/i;
const cmpCodeUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const NON_TICKET_PREFIXES = new Set([
  'SHA', 'UTF', 'ISO', 'TLS', 'SSL', 'HTTP', 'HTTPS', 'PCI', 'CVE', 'CWE',
  'RFC', 'NIST', 'SOC', 'AES', 'RSA', 'ECDSA', 'SPDX', 'WCAG', 'FIPS', 'IEEE',
  'ANSI', 'ASCII', 'BASE', 'UTF8', 'MD', 'HMAC', 'JWT', 'OIDC', 'OAUTH', 'SAML',
  'X509', 'PKCS', 'ASN', 'DER', 'PEM', 'JWK', 'JSON', 'YAML', 'TOML', 'HTML',
  'CSS', 'DOM', 'CORS', 'CSP', 'HSTS', 'DNS', 'TCP', 'UDP', 'IP', 'IPV',
  'SSH', 'SFTP', 'GRPC', 'REST', 'SOAP', 'SQL', 'NO', 'EOF', 'EULA', 'SLA',
  'GDPR', 'HIPAA', 'CCPA', 'DORA', 'CRA', 'NIS', 'SBOM', 'SLSA', 'VEX', 'SARIF',
  'OWASP', 'MITRE', 'ATT', 'CK', 'RL', 'ST',
]);

export const NON_WAIVABLE_RULES = Object.freeze(new Set(['RL-005', 'RL-007']));
export const WAIVABLE_RULES = Object.freeze(new Set(['RL-001', 'RL-002', 'RL-003', 'RL-004', 'RL-006']));
export const ALLOWED_POLICY_KEYS = Object.freeze(new Set(['waivedRules', 'waivers', 'owner', 'reason', 'expiresAt']));
export const ALLOWED_WAIVER_KEYS = Object.freeze(new Set(['rule', 'ruleId', 'owner', 'reason', 'expiresAt']));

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
    help: 'Reference a tracked issue key (for example PROJ-123) in every commit message when commits-file is provided, or in the PR title/body when no commits-file is supplied.',
  },
  'RL-004': {
    name: 'MissingIndependentApproval',
    control: 'SOC 2 CC8.1 / Segregation of Duties',
    short: 'Release PR lacks independent non-author reviewer approval on current head commit or has unresolved CHANGES_REQUESTED reviews',
    help: 'Resolve all CHANGES_REQUESTED reviews and require at least one fresh approving reviewer distinct from the pull request author before deploy.',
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
    short: 'Release artifact SHA-256 digest drifted from baseline manifest, baseline artifact is missing, or unexpected extra artifact is present',
    help: 'Verify build reproducibility or refresh the signed baseline attestation manifest intentionally.',
  },
  'RL-007': {
    name: 'ProLicenseRequiredForEnterpriseControl',
    control: 'Licensing Gate',
    short: 'Org Ed25519 attestation signing or waiver policy requires a Pro Team/Enterprise offline license',
    help: 'Provide a valid offline Ed25519 .lic via REVCLAMP_LICENSE_KEY, REVCLAVE_LICENSE_KEY, or license-file (https://releaseledger-cli.revclamp.com/#pricing).',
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
  const out = Object.create(null);
  const keys = Object.keys(value).sort(cmpCodeUnits);
  for (const k of keys) {
    if (DANGEROUS_KEYS.has(k)) continue;
    if (value[k] !== undefined) {
      out[k] = canonicalSortValue(value[k]);
    }
  }
  return out;
}

export function canonicalizeObject(value) {
  return canonicalSortValue(value);
}

export function deepSanitizeStrings(value, fn) {
  if (typeof value === 'string') {
    return fn(value);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepSanitizeStrings(item, fn));
  }
  const out = Object.create(null);
  for (const k of Object.keys(value)) {
    if (DANGEROUS_KEYS.has(k)) continue;
    if (value[k] !== undefined) {
      out[k] = deepSanitizeStrings(value[k], fn);
    }
  }
  return out;
}

export function escapeMarkdownCell(val) {
  const scrubbed = redactReleaseText(String(val ?? '')).redactedText;
  return stripBidiControls(stripControlAndSurrogates(scrubbed))
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/([\\|\[\]<>`])/g, '\\$1')
    .trim();
}

export function escapeCsvCell(val) {
  const scrubbed = redactReleaseText(String(val ?? '')).redactedText;
  const cleaned = stripBidiControls(stripControlAndSurrogates(scrubbed));
  const singleLine = cleaned.replace(/[\r\n\t\u2028\u2029]+/g, ' ');
  const neutralized =
    OWASP_FORMULA_RE.test(cleaned) || OWASP_FORMULA_RE.test(singleLine) ? `'${singleLine}` : singleLine;
  if (/[",]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function canonicalJsonStringify(obj) {
  return JSON.stringify(canonicalSortValue(obj), null, 2) + '\n';
}

export function sha256HexUtf8(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

export function extractTicketKeys(text) {
  const found = new Set();
  const s = stripInvisibleUnicode(text);
  JIRA_TICKET_RE.lastIndex = 0;
  let m;
  while ((m = JIRA_TICKET_RE.exec(s)) !== null) {
    const key = m[1];
    const dashIdx = key.indexOf('-');
    const prefix = dashIdx > 0 ? key.slice(0, dashIdx) : '';
    if (NON_TICKET_PREFIXES.has(prefix)) continue;
    found.add(key);
  }
  return [...found].sort(cmpCodeUnits);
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

function extractActorLogin(raw) {
  if (typeof raw === 'string') return raw.trim();
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    if (typeof raw.login === 'string') return raw.login.trim();
    if (raw.user && typeof raw.user === 'object' && !Array.isArray(raw.user) && typeof raw.user.login === 'string') {
      return raw.user.login.trim();
    }
  }
  return '';
}

function parsePositivePrNumber(raw) {
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw > 0 ? raw : null;
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    const n = Number(raw.trim());
    return Number.isSafeInteger(n) && n > 0 ? n : null;
  }
  return null;
}

function normalizeActorList(rawList, scrubFn) {
  const byLower = new Map();
  for (const item of Array.isArray(rawList) ? rawList : []) {
    const extracted = extractActorLogin(item);
    if (!extracted) continue;
    const clean = stripInvisibleUnicode(scrubFn(extracted)).trim().slice(0, 128);
    if (!clean) continue;
    const lower = clean.toLowerCase();
    if (!byLower.has(lower)) {
      byLower.set(lower, clean);
    }
  }
  return [...byLower.values()].sort(cmpCodeUnits);
}

/**
 * Builds deterministic canonical release attestation manifest and evaluates CC8.1 policy gates RL-001..RL-007.
 */
export function buildReleaseAttestation(params) {
  const rawSecrets = new Set();
  const scrubbedRules = new Set();
  let totalScrubCount = 0;
  const extraScrub = typeof params.scrubSecret === 'function' ? params.scrubSecret : null;

  const scrubText = (input) => {
    let text = String(input ?? '');
    if (extraScrub) {
      const pre = extraScrub(text);
      if (pre !== text) {
        totalScrubCount += 1;
        scrubbedRules.add('REGISTERED_SECRET');
        text = pre;
      }
    }
    const res = redactReleaseText(text);
    if (res.redactionCount > 0) {
      totalScrubCount += res.redactionCount;
      for (const r of res.matchedRules) scrubbedRules.add(r);
      for (const s of res.rawSecrets) rawSecrets.add(s);
    }
    text = res.redactedText;
    if (extraScrub) {
      const post = extraScrub(text);
      if (post !== text) {
        totalScrubCount += 1;
        scrubbedRules.add('REGISTERED_SECRET');
        text = post;
      }
    }
    return stripBidiControls(text);
  };

  const releaseVersion = stripInvisibleUnicode(scrubText(String(params.releaseVersion || '').trim())).trim();
  const commitSha = stripInvisibleUnicode(scrubText(String(params.commitSha || '').trim())).trim();
  const environment = stripInvisibleUnicode(scrubText(String(params.environment || 'production').trim() || 'production')).trim();
  const repository = stripInvisibleUnicode(scrubText(String(params.repository || '').trim())).trim();
  const timestampUtc = stripBidiControls(String(params.timestampUtc || new Date().toISOString()));

  // Normalize & scrub artifacts sorted strictly by POSIX path (locale-independent UTF-16 code units)
  const artifacts = [...(params.artifacts || [])]
    .map((a) => ({
      path: scrubText(a.path),
      sha256: stripBidiControls(String(a.sha256)),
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
  let staleApprovers = [];
  if (params.prMetadata && typeof params.prMetadata === 'object' && !Array.isArray(params.prMetadata)) {
    const prTitle = scrubText(String(params.prMetadata.title || '').trim()).slice(0, 512);
    const prBody = scrubText(String(params.prMetadata.body || '').trim()).slice(0, 4000);
    const prAuthor = stripInvisibleUnicode(scrubText(extractActorLogin(params.prMetadata.author))).trim().slice(0, 128);
    const approvers = normalizeActorList(params.prMetadata.approvers, scrubText);
    const changesRequestedBy = normalizeActorList(params.prMetadata.changesRequestedBy, scrubText);
    staleApprovers = normalizeActorList(params.prMetadata.staleApprovers, scrubText);
    const prKeys = extractTicketKeys(`${prTitle}\n${prBody}`);
    for (const k of prKeys) ticketSet.add(k);
    const independentApprovers = prAuthor
      ? approvers.filter(
          (rev) => stripInvisibleUnicode(rev).toLowerCase() !== stripInvisibleUnicode(prAuthor).toLowerCase()
        )
      : [];
    prMeta = {
      approvers,
      author: prAuthor,
      changesRequestedBy,
      independentApprovers,
      number: parsePositivePrNumber(params.prMetadata.number),
      ...(staleApprovers.length > 0 ? { staleApprovers } : {}),
      tickets: prKeys,
      title: prTitle,
    };
  }

  const tickets = [...ticketSet].sort(cmpCodeUnits);

  // Evaluate deterministic CC8.1 policy rules (RL-001..RL-007) with non-waivable & expiry enforcement
  const parsedNowMs = parseStrictIsoUtcMs(timestampUtc);
  const nowMs = Number.isFinite(parsedNowMs) ? parsedNowMs : Date.now();
  const activeWaiversByRule = new Map();
  const expiredWaivers = [];

  const topOwner =
    typeof params.proPolicy?.owner === 'string' && params.proPolicy.owner.trim()
      ? scrubText(params.proPolicy.owner.trim()).slice(0, 128)
      : null;
  const topReason =
    typeof params.proPolicy?.reason === 'string' && params.proPolicy.reason.trim()
      ? scrubText(params.proPolicy.reason.trim()).slice(0, 256)
      : null;
  const topExpiresAt =
    typeof params.proPolicy?.expiresAt === 'string' && params.proPolicy.expiresAt.trim()
      ? scrubText(params.proPolicy.expiresAt.trim()).slice(0, 64)
      : null;

  const registerWaiver = (rawRuleId, meta = {}) => {
    const ruleId = stripInvisibleUnicode(String(rawRuleId ?? '')).trim().toUpperCase();
    if (!ruleId || !WAIVABLE_RULES.has(ruleId) || NON_WAIVABLE_RULES.has(ruleId)) {
      return;
    }
    const owner =
      typeof meta.owner === 'string' && meta.owner.trim()
        ? scrubText(meta.owner.trim()).slice(0, 128)
        : topOwner;
    const reason =
      typeof meta.reason === 'string' && meta.reason.trim()
        ? scrubText(meta.reason.trim()).slice(0, 256)
        : topReason;
    const expiresAt =
      typeof meta.expiresAt === 'string' && meta.expiresAt.trim()
        ? scrubText(meta.expiresAt.trim()).slice(0, 64)
        : topExpiresAt;

    if (expiresAt !== null) {
      const expMs = parseStrictIsoUtcMs(expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) {
        expiredWaivers.push({
          expiresAt,
          owner,
          reason,
          ruleId,
        });
        return;
      }
    }
    activeWaiversByRule.set(ruleId, {
      expiresAt,
      owner,
      reason,
      ruleId,
    });
  };

  if (Array.isArray(params.proPolicy?.waivedRules)) {
    for (const r of params.proPolicy.waivedRules) {
      if (typeof r === 'string') {
        registerWaiver(r);
      } else if (r && typeof r === 'object' && !Array.isArray(r)) {
        registerWaiver(r.ruleId || r.rule, r);
      }
    }
  }
  if (Array.isArray(params.proPolicy?.waivers)) {
    for (const w of params.proPolicy.waivers) {
      if (w && typeof w === 'object' && !Array.isArray(w)) {
        registerWaiver(w.ruleId || w.rule, w);
      }
    }
  }

  const violations = [];
  const waivedRuleIdsSet = new Set();
  const appliedWaiversMap = new Map();
  let waivedCount = 0;

  const pushViolation = (ruleId, target, message) => {
    if (
      params.hasProLicense &&
      WAIVABLE_RULES.has(ruleId) &&
      !NON_WAIVABLE_RULES.has(ruleId) &&
      activeWaiversByRule.has(ruleId)
    ) {
      waivedCount += 1;
      waivedRuleIdsSet.add(ruleId);
      if (!appliedWaiversMap.has(ruleId)) {
        appliedWaiversMap.set(ruleId, activeWaiversByRule.get(ruleId));
      }
      return;
    }
    const meta = POLICY_RULES[ruleId];
    violations.push({
      control: meta.control,
      message: stripBidiControls(message),
      ruleId,
      severity: 'error',
      target: stripBidiControls(target || 'release-attestation'),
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
    } else if (!prMeta.author) {
      pushViolation(
        'RL-004',
        `PR#${prMeta.number || 'unknown'}`,
        'Pull request is missing author identity; cannot verify independent reviewer approval.'
      );
    } else {
      if (prMeta.changesRequestedBy.length > 0) {
        pushViolation(
          'RL-004',
          `PR#${prMeta.number || 'unknown'}`,
          `Pull request has unresolved CHANGES_REQUESTED review(s) from: ${prMeta.changesRequestedBy.join(', ')}.`
        );
      }
      if (prMeta.independentApprovers.length === 0) {
        const reason =
          staleApprovers.length > 0
            ? `Pull request approval(s) from ${staleApprovers.join(', ')} are stale (submitted on an older commit SHA); independent reviewer approval on current head commit is required.`
            : prMeta.approvers.length > 0
              ? 'Pull request was self-approved by its author; independent reviewer approval is required.'
              : 'Pull request has zero approving reviewers; independent reviewer approval is required.';
        pushViolation('RL-004', `PR#${prMeta.number || 'unknown'}`, reason);
      }
    }
  }

  // Baseline checksum comparison (RL-006) - scrub untrusted baseline path & sha256 before reporting
  let baselineSummary = null;
  if (params.baselineManifest && typeof params.baselineManifest === 'object') {
    const expectedList = Array.isArray(params.baselineManifest.artifacts) ? params.baselineManifest.artifacts : [];
    const actualMap = new Map(artifacts.map((a) => [a.path, a]));
    const seenBaselinePaths = new Set();
    let matched = 0;
    let drifted = 0;
    let missing = 0;
    let added = 0;
    for (const exp of expectedList) {
      if (!exp || typeof exp !== 'object' || Array.isArray(exp) || typeof exp.path !== 'string' || !exp.path.trim()) {
        drifted += 1;
        pushViolation('RL-006', '(baseline)', 'Baseline manifest contains an invalid artifact entry (missing string "path").');
        continue;
      }
      const rawExpSha = typeof exp.sha256 === 'string' ? stripInvisibleUnicode(exp.sha256).trim() : '';
      const safeExpPath = stripInvisibleUnicode(scrubText(exp.path.trim())).trim();
      if (!/^[a-f0-9]{64}$/i.test(rawExpSha)) {
        drifted += 1;
        pushViolation('RL-006', safeExpPath, `Baseline artifact "${safeExpPath}" has an invalid SHA-256 digest.`);
        continue;
      }
      if (seenBaselinePaths.has(safeExpPath)) {
        drifted += 1;
        pushViolation('RL-006', safeExpPath, `Baseline manifest contains duplicate entry for artifact "${safeExpPath}".`);
        continue;
      }
      seenBaselinePaths.add(safeExpPath);
      const safeExpSha = scrubText(rawExpSha.toLowerCase());
      const act = actualMap.get(safeExpPath) || [...actualMap.entries()].find(([p]) => stripInvisibleUnicode(p).trim() === safeExpPath)?.[1];
      if (!act) {
        missing += 1;
        pushViolation('RL-006', safeExpPath, `Baseline artifact "${safeExpPath}" is missing from current release tree.`);
      } else if (act.sha256.toLowerCase() !== safeExpSha) {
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
    for (const act of artifacts) {
      const normActPath = stripInvisibleUnicode(act.path).trim();
      if (!seenBaselinePaths.has(normActPath)) {
        added += 1;
        pushViolation(
          'RL-006',
          act.path,
          `Unexpected artifact "${act.path}" (SHA-256 ${act.sha256.slice(0, 12)}...) is absent from baseline manifest.`
        );
      }
    }
    baselineSummary = { added, drifted, expected: expectedList.length, matched, missing };
  }

  const skippedEntries = [
    ...new Set(
      (Array.isArray(params.skippedEntries) ? params.skippedEntries : [])
        .map((entry) => stripInvisibleUnicode(scrubText(String(entry ?? ''))).trim())
        .filter(Boolean)
    ),
  ].sort(cmpCodeUnits);

  if (totalScrubCount > 0) {
    pushViolation(
      'RL-005',
      'release-metadata',
      `Detected and scrubbed ${totalScrubCount} secret(s) in release metadata (${[...scrubbedRules].sort(cmpCodeUnits).join(', ')}). Rotate exposed credentials.`
    );
  }

  if (params.proFeatureViolation) {
    pushViolation('RL-007', 'license', scrubText(params.proFeatureViolation));
  }

  violations.sort((a, b) => cmpCodeUnits(a.ruleId, b.ruleId) || cmpCodeUnits(a.target, b.target));
  const passed = violations.length === 0;
  const waivedRuleIds = [...waivedRuleIdsSet].sort(cmpCodeUnits);
  const waiversApplied = [...appliedWaiversMap.values()].sort((a, b) => cmpCodeUnits(a.ruleId, b.ruleId));
  expiredWaivers.sort((a, b) => cmpCodeUnits(a.ruleId, b.ruleId));

  const rawUnsignedManifest = {
    artifacts,
    baselineCheck: baselineSummary,
    commits,
    commitSha,
    complianceFramework: 'SOC 2 CC8.1 / ISO 27001 A.8.32',
    environment,
    expiredWaivers,
    gatePassed: passed,
    generator: 'revclamp-releaseledger-github-action',
    pullRequest: prMeta,
    releaseVersion,
    repository,
    schemaVersion: ATTESTATION_SCHEMA_VERSION,
    secretsScrubbedCount: totalScrubCount,
    skippedEntries,
    tickets,
    timestampUtc,
    violations,
    waivedCount,
    waivedRuleIds,
    waiversApplied,
  };

  // Pre-serialization defense-in-depth scrub & BiDi stripping BEFORE hashing and signing
  const unsignedManifest = canonicalSortValue(
    deepSanitizeStrings(rawUnsignedManifest, (s) => stripBidiControls(extraScrub ? extraScrub(s) : s))
  );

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
    artifacts: finalManifest.artifacts,
    tickets: finalManifest.tickets,
    commits: finalManifest.commits,
    prMeta: finalManifest.pullRequest,
    violations: finalManifest.violations,
    waivedCount,
    waivedRuleIds,
    waiversApplied,
    expiredWaivers,
    skippedEntries,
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

export function sanitizeSarifUri(rawPath, fallback = 'workspace', extraScrub = null) {
  const preScrubbed = typeof extraScrub === 'function' ? extraScrub(String(rawPath ?? '')) : String(rawPath ?? '');
  const decoded = safePercentDecodeBounded(preScrubbed, 3)
    .replace(/\\/g, '/')
    .replace(/^file:\/+/i, '')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const parts = decoded
    .split('/')
    .map((seg) => stripBidiControls(stripControlAndSurrogates(seg)))
    .filter((seg) => {
      const check = stripInvisibleUnicode(seg).trim();
      return check && check !== '.' && check !== '..';
    });
  let joined = redactReleaseText(parts.join('/')).redactedText;
  if (typeof extraScrub === 'function') {
    joined = extraScrub(joined);
  }
  return stripBidiControls(stripControlAndSurrogates(joined)) || fallback;
}

function scrubSarifField(rawValue, extraScrub = null) {
  let s = String(rawValue ?? '');
  if (typeof extraScrub === 'function') s = extraScrub(s);
  s = redactReleaseText(s).redactedText;
  if (typeof extraScrub === 'function') s = extraScrub(s);
  return stripBidiControls(stripControlAndSurrogates(s));
}

export function formatSarif(attestation, toolVersion = '1.0.4', options = {}) {
  const extraScrub = typeof options?.scrub === 'function' ? options.scrub : null;
  const violations = Array.isArray(attestation?.violations) ? attestation.violations : [];
  const usedRuleIds = [...new Set(violations.map((v) => v.ruleId))].sort();
  const rules = usedRuleIds.map((ruleId) => {
    const safeRuleId = scrubSarifField(ruleId, extraScrub);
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
    const safeRuleId = scrubSarifField(v.ruleId, extraScrub);
    const safeControl = scrubSarifField(v.control, extraScrub);
    const safeMsg = scrubSarifField(v.message, extraScrub);
    const safeTarget = sanitizeSarifUri(v.target || 'release-attestation.json', 'workspace', extraScrub);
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
                informationUri: SARIF_INFO_URI,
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

export function formatTerminal(attestation, licenseBanner = '', notices = []) {
  const cleanLine = (val) =>
    stripBidiControls(
      stripControlAndSurrogates(
        redactReleaseText(val).redactedText.replace(/[\u0000-\u001f\u007f-\u009f\r\n\u2028\u2029]+/g, ' ')
      )
    );
  const m = attestation.manifest;
  const waivedSuffix =
    Array.isArray(m.waivedRuleIds) && m.waivedRuleIds.length > 0
      ? ` (${m.waivedRuleIds.map(cleanLine).join(', ')})`
      : '';
  const lines = [
    `RevClamp ReleaseLedger CI Gate: ${attestation.passed ? 'PASS' : 'FAIL'}`,
    `Release:  ${cleanLine(m.releaseVersion || '(unset)')} | commit=${cleanLine(m.commitSha || '(unset)')} | env=${cleanLine(m.environment)}`,
    `Manifest: sha256=${cleanLine(attestation.manifestSha256)} (${m.artifacts.length} artifact(s), ${m.tickets.length} ticket(s))`,
    `Policy:   ${m.violations.length} violation(s) | ${m.waivedCount} waived${waivedSuffix} | ${m.secretsScrubbedCount} secret(s) scrubbed`,
  ];
  if (licenseBanner) {
    lines.push(`License:  ${cleanLine(licenseBanner)}`);
  }
  if (m.violations.length > 0) {
    lines.push('');
    lines.push('Policy Violations:');
    for (const v of m.violations) {
      lines.push(`  - [${cleanLine(v.ruleId)}] (${cleanLine(v.control)}) ${cleanLine(v.target)}: ${cleanLine(v.message)}`);
    }
  }
  const noticeList =
    Array.isArray(notices) && notices.length > 0
      ? notices
      : Array.isArray(m.skippedEntries) && m.skippedEntries.length > 0
        ? m.skippedEntries.map((entry) => `Skipped entry inside artifacts-path: ${entry}`)
        : [];
  if (noticeList.length > 0) {
    lines.push('');
    lines.push('Notices:');
    for (const n of noticeList) {
      lines.push(`  - ${cleanLine(n)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}
