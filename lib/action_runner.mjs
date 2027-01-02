/**
 * Pure zero-dependency GitHub Action engine for RevClamp ReleaseLedger CI Gate.
 *
 * Security & Zero-Egress Invariants:
 * - Zero shell/bash invocation (100% pure Node.js 20 ESM).
 * - Immediately emits ::add-mask:: for INPUT_LICENSE-KEY, INPUT_LICENSE_KEY, REVCLAMP_LICENSE_KEY,
 *   REVCLAVE_LICENSE_KEY, RELEASELEDGER_LICENSE_JSON, INPUT_GITHUB-TOKEN, INPUT_GITHUB_TOKEN,
 *   GITHUB_TOKEN, contained license-file, and contained signing-key-file secrets BEFORE processing.
 * - JSON-aware secret masking prevents corrupting generic JSON fields in manifests or SARIF.
 * - Strict zero-echo guarantee: scrubbed secrets and env secrets are redacted BEFORE
 *   HTML/Markdown escaping and BEFORE final UTF-8 truncation (<= 1 MiB summary, <= 64 KiB PR comment).
 * - Zero outbound network calls by default (fetch-pr-metadata=false, post-pr-comment=false).
 * - Strict GITHUB_API_URL pre-URL traversal + SSRF/private/NAT64 IPv6 blocking + redirect: 'error'
 *   + bounded 1..10 page same-origin Link pagination + timeout <= 10s.
 * - Per-segment lstatSync + O_NOFOLLOW containment; collectAllowedRoots omits os.tmpdir() whenever
 *   GITHUB_WORKSPACE or RUNNER_TEMP is configured.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_MAX_ARTIFACT_BYTES,
  HARD_MAX_ARTIFACT_BYTES,
  HARD_MAX_FILES,
  hashReleaseArtifacts,
  readBoundedUtf8FileSync,
} from './artifact_hasher.mjs';
import {
  ALLOWED_POLICY_KEYS,
  ALLOWED_WAIVER_KEYS,
  NON_WAIVABLE_RULES,
  WAIVABLE_RULES,
  buildReleaseAttestation,
  formatSarif,
  formatTerminal,
} from './attestation_engine.mjs';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  parseStrictIsoUtcMs,
  verifyOfflineLicense,
} from './license_engine.mjs';
import { redactReleaseText, safeJsonParse, stripBidiControls, stripInvisibleUnicode } from './secret_redactor.mjs';

export const ACTION_VERSION = '1.0.4';
export const FREE_MAX_ARTIFACTS = 25;
export const DEFAULT_PRO_MAX_FILES = 5000;
export const MAX_STEP_SUMMARY_BYTES = 1024 * 1024;
export const MAX_PR_COMMENT_BYTES = 65536;
export const PR_COMMENT_MARKER = '<!-- revclamp-releaseledger-ci-gate -->';
export const MAX_ANNOTATIONS = 10;
export const GITHUB_API_TIMEOUT_MS = 10000;
export const GITHUB_API_MAX_RETRIES = 3;
export const GITHUB_API_MAX_PAGES = 10;

const PRICING_URL = 'https://releaseledger-cli.revclamp.com/#pricing';
const SAFE_REPO_RE = /^(?!\.{1,2}\/)[A-Za-z0-9._-]+\/(?!\.{1,2}$)[A-Za-z0-9._-]+$/;
const SAFE_OUTPUT_KEY_RE = /^[a-z0-9_-]+$/;
const SIMPLE_OUTPUT_VAL_RE = /^[A-Za-z0-9_./:+=-]*$/;
const SENSITIVE_JSON_KEY_RE = /(?:token|secret|password|apikey|privatekey|^d$)/i;
const JWK_PRIVATE_KEY_FIELDS = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'k']);

export function escapeWorkflowData(input) {
  return stripBidiControls(String(input ?? ''))
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeWorkflowProperty(input) {
  return escapeWorkflowData(input)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeHtmlMarkdown(input) {
  const s = String(input ?? '');
  let cleaned = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code === 0x2028 || code === 0x2029) {
      cleaned += ' ';
      continue;
    }
    if (
      (code >= 0x00 && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x061c ||
      code === 0x200e ||
      code === 0x200f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          cleaned += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    cleaned += s[i];
  }
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\|/g, '&#124;')
    .replace(/`/g, '&#96;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/\(/g, '&#40;')
    .replace(/\)/g, '&#41;');
}

export function truncateUtf8Bytes(text, maxBytes, noticeSuffix) {
  const raw = String(text ?? '');
  if (Buffer.byteLength(raw, 'utf8') <= maxBytes && raw.length <= maxBytes) {
    return raw;
  }
  const suffix = String(noticeSuffix || '\n\n_[Truncated to size limit]_\n');
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const budget = Math.max(0, maxBytes - suffixBytes);
  if (budget === 0) {
    return suffix.slice(0, maxBytes);
  }
  let usedBytes = 0;
  let endIdx = 0;
  for (let i = 0; i < raw.length; ) {
    const cp = raw.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    const chBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (usedBytes + chBytes > budget || endIdx + step + suffix.length > maxBytes) {
      break;
    }
    usedBytes += chBytes;
    endIdx += step;
    i += step;
  }
  return raw.slice(0, endIdx) + suffix;
}

function getActionInput(env, name, defaultValue = '') {
  const ghKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/[ -]/g, '_').toUpperCase()}`;
  const val = env[ghKey] !== undefined ? env[ghKey] : env[altKey];
  if (val === undefined || val === null) return defaultValue;
  const trimmed = String(val).trim();
  return trimmed === '' ? defaultValue : trimmed;
}

function parseBoolInput(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const low = String(val).trim().toLowerCase();
  if (low === 'true' || low === '1' || low === 'yes') return true;
  if (low === 'false' || low === '0' || low === 'no') return false;
  return null;
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

function tryRealPath(p) {
  if (!p) return null;
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

/**
 * Returns canonical allowed root directories.
 * Omits shared os.tmpdir() whenever GITHUB_WORKSPACE or RUNNER_TEMP is configured.
 */
export function collectAllowedRoots(cwd, env, includeTempRoots = true) {
  const roots = [];
  const addRoot = (candidate) => {
    const real = tryRealPath(candidate);
    if (real && !roots.includes(real)) {
      roots.push(real);
    }
  };
  if (env.GITHUB_WORKSPACE) {
    addRoot(env.GITHUB_WORKSPACE);
  } else {
    addRoot(cwd);
  }
  if (includeTempRoots) {
    if (env.RUNNER_TEMP) {
      addRoot(env.RUNNER_TEMP);
    } else if (!env.GITHUB_WORKSPACE) {
      addRoot(os.tmpdir());
    }
  }
  return roots;
}

function walkSegmentsContainment(realBase, canonicalTarget, rawPath, { forbidSymlinks }) {
  const relFromBase = path.relative(realBase, canonicalTarget);
  if (relFromBase === '..' || relFromBase.startsWith('..' + path.sep) || path.isAbsolute(relFromBase)) {
    return { ok: false, error: `Path "${rawPath}" escapes allowed root directory.` };
  }
  const segments = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        break;
      }
      return { ok: false, error: `Cannot inspect path "${rawPath}": ${err?.code || 'stat error'}` };
    }
    if (lst.isSymbolicLink()) {
      if (forbidSymlinks) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      let realLinkTarget;
      try {
        realLinkTarget = fs.realpathSync(cur);
      } catch {
        return { ok: false, error: `Refusing dangling symbolic link "${rawPath}".` };
      }
      if (!isWithinRealDir(realBase, realLinkTarget)) {
        return { ok: false, error: `Symbolic link "${rawPath}" resolves outside allowed root directory.` };
      }
    }
  }
  return { ok: true, resolved: canonicalTarget };
}

export function resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots = true } = {}) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    const segCheck = walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: false });
    if (!segCheck.ok) return segCheck;
    let realTarget;
    try {
      realTarget = fs.realpathSync(canonicalTarget);
    } catch (err) {
      return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || 'access error'}` };
    }
    if (!isWithinRealDir(baseRoot, realTarget)) {
      return { ok: false, error: `Path "${rawPath}" resolves outside allowed root directory.` };
    }
    return { ok: true, resolved: realTarget };
  }

  const allowedRoots = collectAllowedRoots(cwd, env, allowTempRoots);
  let realTarget;
  try {
    realTarget = fs.realpathSync(rawPath);
  } catch (err) {
    return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || 'access error'}` };
  }
  if (!allowedRoots.some((root) => isWithinRealDir(root, realTarget))) {
    return { ok: false, error: `Absolute path "${rawPath}" is outside allowed workspace/runner roots.` };
  }
  return { ok: true, resolved: realTarget };
}

export function resolveSafeWritePath(rawPath, cwd, env) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Output path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    if (canonicalTarget === baseRoot) {
      return { ok: false, error: `Output path "${rawPath}" cannot overwrite workspace root.` };
    }
    return walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
  }

  const allowedRoots = collectAllowedRoots(cwd, env, true);
  const absTarget = path.resolve(rawPath);
  let anc = absTarget;
  let realAnc = null;
  for (let depth = 0; depth < 64; depth += 1) {
    try {
      const lst = fs.lstatSync(anc);
      if (anc === absTarget && lst.isSymbolicLink()) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      realAnc = fs.realpathSync(anc);
      break;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = path.dirname(anc);
        if (parent === anc) break;
        anc = parent;
        continue;
      }
      return { ok: false, error: `Cannot inspect output path "${rawPath}": ${err?.code || 'stat error'}` };
    }
  }
  if (!realAnc) {
    return { ok: false, error: `Cannot resolve ancestor for output path "${rawPath}".` };
  }
  const suffix = path.relative(anc, absTarget);
  const canonicalTarget = suffix ? path.join(realAnc, suffix) : realAnc;
  const matchingRoot = allowedRoots.find((root) => isWithinRealDir(root, realAnc));
  if (!matchingRoot) {
    return { ok: false, error: `Absolute output path "${rawPath}" is outside allowed workspace/runner roots.` };
  }
  if (canonicalTarget === matchingRoot) {
    return { ok: false, error: `Output path "${rawPath}" cannot overwrite root directory.` };
  }
  return walkSegmentsContainment(matchingRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
}

function writeSafeOutputFile(filePath, content, scrub) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_TRUNC |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error('Target must be a regular file');
    }
    fs.writeFileSync(fd, scrub(content), 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function buildSecretGuards(env, cwd) {
  const maskLines = [];
  const maskSeen = new Set();
  const scrubTokens = new Set();

  const emitMask = (token) => {
    if (typeof token !== 'string' || token.length < 4 || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(token)) return;
    const escaped = escapeWorkflowData(token);
    if (!maskSeen.has(escaped)) {
      maskSeen.add(escaped);
      maskLines.push(`::add-mask::${escaped}`);
    }
  };

  const registerSecret = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    scrubTokens.add(raw);
    scrubTokens.add(trimmed);

    let parsedObj = null;
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const candidate = safeJsonParse(trimmed);
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
          parsedObj = candidate;
        }
      } catch {
        parsedObj = null;
      }
    }

    if (parsedObj) {
      const compact = JSON.stringify(parsedObj);
      scrubTokens.add(compact);
      emitMask(compact);
      if (!raw.includes('\n') && !raw.includes('\r')) {
        emitMask(trimmed);
      }
      if (typeof parsedObj.signature === 'string' && parsedObj.signature.length >= 4) {
        scrubTokens.add(parsedObj.signature);
        emitMask(parsedObj.signature);
      }
      if (typeof parsedObj.licenseId === 'string' && parsedObj.licenseId.length >= 4) {
        scrubTokens.add(parsedObj.licenseId);
        emitMask(parsedObj.licenseId);
      }
      const isJwk = typeof parsedObj.kty === 'string';
      for (const [k, v] of Object.entries(parsedObj)) {
        if ((SENSITIVE_JSON_KEY_RE.test(k) || (isJwk && JWK_PRIVATE_KEY_FIELDS.has(k))) && typeof v === 'string' && v.length >= 4) {
          scrubTokens.add(v);
          emitMask(v);
        }
      }
      return;
    }

    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t) continue;
      emitMask(t);
      if (t.length >= 8) {
        scrubTokens.add(t);
      }
    }
    if (!raw.includes('\n') && !raw.includes('\r')) {
      emitMask(trimmed);
    }
  };

  registerSecret(env['INPUT_LICENSE-KEY']);
  registerSecret(env.INPUT_LICENSE_KEY);
  registerSecret(env.REVCLAMP_LICENSE_KEY);
  registerSecret(env.REVCLAVE_LICENSE_KEY);
  registerSecret(env.RELEASELEDGER_LICENSE_JSON);
  registerSecret(env['INPUT_GITHUB-TOKEN']);
  registerSecret(env.INPUT_GITHUB_TOKEN);
  registerSecret(env.GITHUB_TOKEN);

  for (const secretFileRaw of [
    getActionInput(env, 'license-file', '') || String(env.RELEASELEDGER_LICENSE_PATH || '').trim(),
    getActionInput(env, 'signing-key-file', ''),
  ]) {
    if (!secretFileRaw) continue;
    const safePath = resolveContainedReadPath(secretFileRaw, cwd, env, { allowTempRoots: true });
    if (safePath.ok) {
      const secretRead = readBoundedUtf8FileSync(safePath.resolved, 65536);
      if (secretRead.ok) {
        registerSecret(secretRead.text);
      }
    }
  }

  for (const token of [...scrubTokens]) {
    if (token.includes('%') && token.length >= 4) {
      const wfEsc = escapeWorkflowData(token);
      if (wfEsc !== token && wfEsc.length >= 6) {
        scrubTokens.add(wfEsc);
      }
    }
  }

  let orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);

  const addTransientScrubTokens = (tokenSet) => {
    let changed = false;
    for (const t of tokenSet) {
      if (typeof t === 'string' && t.length >= 6 && !scrubTokens.has(t)) {
        scrubTokens.add(t);
        if (t.includes('%')) {
          const wfEsc = escapeWorkflowData(t);
          if (wfEsc !== t && wfEsc.length >= 6) {
            scrubTokens.add(wfEsc);
          }
        }
        changed = true;
      }
    }
    if (changed) {
      orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);
    }
  };

  const scrub = (text) => {
    let out = String(text ?? '');
    for (const token of orderedScrub) {
      if (out.includes(token)) {
        out = out.split(token).join('[REDACTED]');
      }
    }
    return out;
  };

  const scrubJsonSerialized = (jsonText) => {
    let out = String(jsonText ?? '');
    for (const token of orderedScrub) {
      const escaped = JSON.stringify(token).slice(1, -1);
      if (escaped.length >= 4 && out.includes(escaped)) {
        out = out.split(escaped).join('[REDACTED]');
      }
    }
    return out;
  };

  return { maskLines, scrub, scrubJsonSerialized, addTransientScrubTokens };
}

export function formatGithubOutputs(outputMap, scrub = (s) => String(s)) {
  const lines = [];
  for (const [key, rawVal] of Object.entries(outputMap)) {
    if (!SAFE_OUTPUT_KEY_RE.test(key)) {
      throw new Error(`Invalid GITHUB_OUTPUT key: ${key}`);
    }
    const val = scrub(String(rawVal ?? ''));
    if (SIMPLE_OUTPUT_VAL_RE.test(val) && !val.includes('\n') && !val.includes('\r')) {
      lines.push(`${key}=${val}`);
    } else {
      let delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      while (val.includes(delim)) {
        delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      }
      lines.push(`${key}<<${delim}`);
      lines.push(val);
      lines.push(delim);
    }
  }
  return lines.join('\n') + '\n';
}

export function buildSafeMarkdownReport(attestation, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_STEP_SUMMARY_BYTES;
  const includeMarker = Boolean(options.includeMarker);
  const scrub = typeof options.scrub === 'function' ? options.scrub : (s) => String(s ?? '');
  const safeCell = (val) => escapeHtmlMarkdown(scrub(val));
  const tierLabel = safeCell(options.tier || 'free');
  const m = attestation.manifest;
  const lines = [];

  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  }
  lines.push(`## RevClamp ReleaseLedger CI Gate: ${attestation.passed ? 'PASS' : 'FAIL'}`);
  lines.push('');
  lines.push(`- **Compliance Framework:** ${safeCell(m.complianceFramework)}`);
  lines.push(`- **Release:** \`${safeCell(m.releaseVersion || '(unset)')}\` | **Environment:** \`${safeCell(m.environment)}\` | **Commit:** \`${safeCell(m.commitSha || '(unset)')}\``);
  lines.push(`- **Manifest SHA-256:** \`${safeCell(attestation.manifestSha256)}\` | **Tier:** \`${tierLabel}\``);
  lines.push(`- **Artifacts Hashed:** ${m.artifacts.length} | **Linked Tickets:** ${m.tickets.length} | **Violations:** ${m.violations.length} | **Waived:** ${m.waivedCount}`);
  if (m.tickets.length > 0) {
    lines.push(`- **Tickets:** ${m.tickets.map((t) => `<code>${safeCell(t)}</code>`).join(', ')}`);
  }
  if (m.pullRequest) {
    lines.push(
      `- **Pull Request:** #${m.pullRequest.number ?? 'n/a'} by <code>${safeCell(m.pullRequest.author || 'unknown')}</code> | Independent Approvers: ${m.pullRequest.independentApprovers.length}`
    );
  }
  if (Array.isArray(m.waiversApplied) && m.waiversApplied.length > 0) {
    const items = m.waiversApplied.map((w) => {
      const meta = [];
      if (w.owner) meta.push(`owner=${safeCell(w.owner)}`);
      if (w.expiresAt) meta.push(`expires=${safeCell(w.expiresAt)}`);
      return meta.length > 0 ? `<code>${safeCell(w.ruleId)}</code> (${meta.join(', ')})` : `<code>${safeCell(w.ruleId)}</code>`;
    });
    lines.push(`- **Waiver Audit Trail:** ${items.join(', ')}`);
  } else if (Array.isArray(m.waivedRuleIds) && m.waivedRuleIds.length > 0) {
    lines.push(`- **Waiver Audit Trail:** ${m.waivedRuleIds.map((r) => `<code>${safeCell(r)}</code>`).join(', ')}`);
  }
  if (m.attestationSignature) {
    lines.push(`- **Org Attestation Signature:** Ed25519 verified (<code>${safeCell(m.attestationSignature.signatureBase64Url.slice(0, 16))}...</code>)`);
  }

  if (m.artifacts.length > 0) {
    lines.push('');
    lines.push('### Release Artifact SHA-256 Manifest');
    lines.push('');
    lines.push('| Artifact Path | Size (bytes) | SHA-256 Digest |');
    lines.push('|---|---:|---|');
    for (const a of m.artifacts) {
      lines.push(`| <code>${safeCell(a.path)}</code> | ${a.sizeBytes} | <code>${safeCell(a.sha256)}</code> |`);
    }
  }

  if (m.violations.length > 0) {
    lines.push('');
    lines.push('### Policy Gate Violations');
    for (const v of m.violations) {
      lines.push(`- **[${safeCell(v.ruleId)}]** (${safeCell(v.control)}) <code>${safeCell(v.target)}</code>: ${safeCell(v.message)}`);
    }
  }

  if (options.notices && options.notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of options.notices) {
      lines.push(`- ${safeCell(n)}`);
    }
  }

  lines.push('');
  const scrubbedMd = stripBidiControls(scrub(lines.join('\n')));
  return truncateUtf8Bytes(
    scrubbedMd,
    maxBytes,
    `\n\n_[ReleaseLedger attestation truncated to ${maxBytes} bytes limit]_\n`
  );
}

function parseIpv6ToHextets(rawHost) {
  if (!rawHost || rawHost.includes('%')) return null;
  let addr = rawHost.toLowerCase();
  // Convert embedded IPv4 dotted-quad tail (for example ::127.0.0.1 or ::ffff:169.254.169.254) into two 16-bit hextets
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const ipv4Tail = addr.slice(lastColon + 1);
    if (net.isIP(ipv4Tail) !== 4) return null;
    const octets = ipv4Tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = (octets[0] << 8) | octets[1];
    const lo = (octets[2] << 8) | octets[3];
    addr = `${addr.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const dblIdx = addr.indexOf('::');
  if (dblIdx !== -1 && addr.indexOf('::', dblIdx + 2) !== -1) return null;

  let groups;
  if (dblIdx !== -1) {
    const leftRaw = addr.slice(0, dblIdx);
    const rightRaw = addr.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(':') : [];
    const right = rightRaw ? rightRaw.split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) return null;
  }

  const out = new Uint16Array(8);
  for (let i = 0; i < 8; i += 1) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = parseInt(groups[i], 16);
  }
  return out;
}

function isForbiddenApiHost(hostname) {
  const h = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    const parts = h.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipVer === 6 || h.includes(':')) {
    const hextets = parseIpv6ToHextets(h);
    if (!hextets) return true;
    // Allow ONLY Global Unicast 2000::/3 (blocks ::, ::1, ::127.0.0.1, ::169.254.169.254, ::ffff:*, 64:ff9b::, 100::, fc00::/7, fe80::/10, ff00::/8)
    if ((hextets[0] & 0xe000) !== 0x2000) return true;
    // Reject special-use ranges inside 2000::/3: 6to4 (2002::/16), Teredo (2001::/32), Documentation (2001:db8::/32, 3fff::/20), Benchmarking (2001:2::/48)
    if (hextets[0] === 0x2002) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0000) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0002 && hextets[2] === 0x0000) return true;
    if (hextets[0] === 0x3fff && (hextets[1] & 0xf000) === 0x0000) return true;
    return false;
  }
  return false;
}

export function validateGithubApiUrl(rawUrl) {
  const rawStr = String(rawUrl || 'https://api.github.com').trim();
  if (/(?:^|[\\/])(?:\.\.|%2e%2e|%2e\.|\.%2e)(?:$|[\\/?#])/i.test(rawStr) || /%2e%2e/i.test(rawStr)) {
    return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
  }
  let u;
  try {
    u = new URL(rawStr);
  } catch {
    return { ok: false, reason: 'Invalid GITHUB_API_URL format' };
  }
  if (u.protocol !== 'https:') {
    return { ok: false, reason: 'GITHUB_API_URL must use https://' };
  }
  if (u.username || u.password) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain credentials' };
  }
  if (u.search || u.hash) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain query parameters or fragments' };
  }
  for (const seg of u.pathname.split('/')) {
    let dec = seg;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      return { ok: false, reason: 'GITHUB_API_URL contains invalid percent-encoding' };
    }
    if (seg === '..' || dec === '..' || dec.includes('/')) {
      return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
    }
  }
  if (isForbiddenApiHost(u.hostname)) {
    return { ok: false, reason: 'GITHUB_API_URL targets a forbidden loopback, private, NAT64, or link-local host' };
  }
  const basePath = u.pathname.replace(/\/+$/, '');
  return { ok: true, origin: u.origin, basePath, base: `${u.origin}${basePath}` };
}

function parseNextLinkUrl(linkHeader, expectedOrigin, expectedPathname) {
  if (!linkHeader || typeof linkHeader !== 'string') return null;
  for (const part of linkHeader.split(',')) {
    const m = part.match(/<([^>]+)>\s*;\s*rel=["']?next["']?/i);
    if (!m) continue;
    let nextUrl;
    try {
      nextUrl = new URL(m[1].trim());
    } catch {
      return null;
    }
    if (
      nextUrl.protocol === 'https:' &&
      nextUrl.origin === expectedOrigin &&
      nextUrl.pathname === expectedPathname &&
      !nextUrl.username &&
      !nextUrl.password
    ) {
      return nextUrl.toString();
    }
    return null;
  }
  return null;
}

function resolvePullRequestNumber(env) {
  if (env.GITHUB_EVENT_PATH) {
    const evRead = readBoundedUtf8FileSync(env.GITHUB_EVENT_PATH, 5 * 1024 * 1024);
    if (evRead.ok) {
      try {
        const ev = safeJsonParse(evRead.text);
        const num = Number(ev?.pull_request?.number ?? ev?.issue?.number ?? ev?.number);
        if (Number.isInteger(num) && num > 0) return num;
      } catch {
        // fallback to GITHUB_REF
      }
    }
  }
  const refMatch = String(env.GITHUB_REF || '').match(/^refs\/pull\/(\d+)\//);
  return refMatch ? Number(refMatch[1]) : null;
}

const GITHUB_API_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;

async function cancelResponseBody(resp) {
  if (typeof resp?.body?.cancel === 'function') {
    try {
      await resp.body.cancel();
    } catch (cancelErr) {
      void cancelErr;
    }
  }
}

function raceWithTimeout(promise, timeoutMs) {
  let timer = null;
  const timeoutPromise = new Promise((resolve) => {
    timer = setTimeout(() => resolve({ __timedOut: true }), timeoutMs);
    timer.unref?.();
  });
  promise.catch(() => {});
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer !== null) clearTimeout(timer);
  });
}

async function readBoundedGithubJson(resp, maxBytes = GITHUB_API_MAX_RESPONSE_BYTES, timeoutMs = GITHUB_API_TIMEOUT_MS) {
  const declaredRaw = resp?.headers?.get?.('Content-Length') ?? resp?.headers?.get?.('content-length') ?? '';
  if (typeof declaredRaw === 'string' && declaredRaw.trim() !== '') {
    const trimmedLen = declaredRaw.trim();
    if (!/^\d+$/.test(trimmedLen)) {
      await cancelResponseBody(resp);
      return { ok: false, error: 'GitHub API returned invalid Content-Length header' };
    }
    const declared = Number(trimmedLen);
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      await cancelResponseBody(resp);
      return { ok: false, error: `GitHub API response exceeded maximum size limit (${maxBytes} bytes)` };
    }
  }
  if (resp?.body && typeof resp.body.getReader === 'function') {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const step = await raceWithTimeout(reader.read(), timeoutMs);
        if (step && step.__timedOut === true) {
          await reader.cancel().catch(() => {});
          return { ok: false, error: `GitHub API response body timed out (${timeoutMs}ms)` };
        }
        const { done, value } = step;
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, error: `GitHub API response exceeded maximum size limit (${maxBytes} bytes)` };
        }
        chunks.push(chunk);
      }
    } catch {
      await cancelResponseBody(resp);
      return { ok: false, error: 'GitHub API returned unreadable response body' };
    } finally {
      reader.releaseLock?.();
    }
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total));
      return { ok: true, data: safeJsonParse(text) };
    } catch {
      return { ok: false, error: 'GitHub API returned non-JSON response' };
    }
  }
  if (typeof resp?.arrayBuffer === 'function') {
    try {
      const ab = await raceWithTimeout(Promise.resolve().then(() => resp.arrayBuffer()), timeoutMs);
      if (ab && ab.__timedOut === true) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response body timed out (${timeoutMs}ms)` };
      }
      if (ab.byteLength > maxBytes) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response exceeded maximum size limit (${maxBytes} bytes)` };
      }
      const text = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(ab));
      return { ok: true, data: safeJsonParse(text) };
    } catch {
      await cancelResponseBody(resp);
      return { ok: false, error: 'GitHub API returned non-JSON response' };
    }
  }
  if (typeof resp?.text === 'function') {
    try {
      const text = await raceWithTimeout(Promise.resolve().then(() => resp.text()), timeoutMs);
      if (text && text.__timedOut === true) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response body timed out (${timeoutMs}ms)` };
      }
      if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > maxBytes) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response exceeded maximum size limit (${maxBytes} bytes)` };
      }
      return { ok: true, data: safeJsonParse(text) };
    } catch {
      await cancelResponseBody(resp);
      return { ok: false, error: 'GitHub API returned non-JSON response' };
    }
  }
  if (typeof resp?.json === 'function') {
    try {
      const data = await raceWithTimeout(Promise.resolve().then(() => resp.json()), timeoutMs);
      if (data && data.__timedOut === true) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response body timed out (${timeoutMs}ms)` };
      }
      const serialized = JSON.stringify(data);
      if (typeof serialized !== 'string' || Buffer.byteLength(serialized, 'utf8') > maxBytes) {
        await cancelResponseBody(resp);
        return { ok: false, error: `GitHub API response exceeded maximum size limit (${maxBytes} bytes)` };
      }
      return { ok: true, data: safeJsonParse(serialized) };
    } catch {
      await cancelResponseBody(resp);
      return { ok: false, error: 'GitHub API returned non-JSON response' };
    }
  }
  await cancelResponseBody(resp);
  return { ok: false, error: 'GitHub API returned non-JSON response' };
}

async function boundedGithubFetch(fetchImpl, url, init) {
  let lastErr = 'GitHub API request failed';
  for (let attempt = 1; attempt <= GITHUB_API_MAX_RETRIES; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), GITHUB_API_TIMEOUT_MS);
    try {
      const resp = await fetchImpl(url, { ...init, redirect: 'error', signal: controller.signal });
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, response: resp };
      }
      if (resp.status >= 400 && resp.status < 500 && resp.status !== 429) {
        await cancelResponseBody(resp);
        return { ok: false, status: resp.status, error: `GitHub API returned HTTP ${resp.status}` };
      }
      await cancelResponseBody(resp);
      lastErr = `GitHub API transient HTTP ${resp.status}`;
    } catch (err) {
      lastErr =
        err?.name === 'AbortError'
          ? `GitHub API timed out (${GITHUB_API_TIMEOUT_MS}ms)`
          : `GitHub API request failed (${err?.code || 'network error'})`;
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 0, error: lastErr };
}

async function fetchPrMetadataFromApi({ env, token, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  const [ownerSeg, repoSeg] = repo.split('/');
  if (
    !SAFE_REPO_RE.test(repo) ||
    ownerSeg === '.' ||
    ownerSeg === '..' ||
    repoSeg === '.' ||
    repoSeg === '..'
  ) {
    return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  }
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) return { ok: false, skipped: true, reason: 'No pull request number found' };
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) return { ok: false, skipped: false, reason: apiCheck.reason };

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-releaseledger-github-action/${ACTION_VERSION}`,
  };

  const prRes = await boundedGithubFetch(fetchImpl, `${apiCheck.base}/repos/${repo}/pulls/${prNumber}`, { method: 'GET', headers });
  if (!prRes.ok) return { ok: false, skipped: false, reason: prRes.error };
  const prParsed = await readBoundedGithubJson(prRes.response);
  if (!prParsed.ok) return { ok: false, skipped: false, reason: prParsed.error };
  const prJson = prParsed.data;
  if (!prJson || typeof prJson !== 'object' || Array.isArray(prJson)) {
    return { ok: false, skipped: false, reason: 'GitHub API returned malformed pull request payload (expected JSON object).' };
  }
  const prHeadSha =
    typeof prJson?.head?.sha === 'string' ? stripInvisibleUnicode(prJson.head.sha).trim().toLowerCase() : '';

  const reviewsPath = `${apiCheck.basePath}/repos/${repo}/pulls/${prNumber}/reviews`;
  let nextRevUrl = `${apiCheck.origin}${reviewsPath}?per_page=100`;
  const latestStateByUser = Object.create(null);

  for (let page = 1; page <= GITHUB_API_MAX_PAGES && nextRevUrl; page += 1) {
    const revRes = await boundedGithubFetch(fetchImpl, nextRevUrl, { method: 'GET', headers });
    if (!revRes.ok) {
      return { ok: false, skipped: false, reason: revRes.error };
    }
    const revParsed = await readBoundedGithubJson(revRes.response);
    if (!revParsed.ok) {
      return { ok: false, skipped: false, reason: revParsed.error };
    }
    const reviews = revParsed.data;
    if (!Array.isArray(reviews)) {
      return { ok: false, skipped: false, reason: 'GitHub API returned malformed pull request reviews payload (expected JSON array).' };
    }
    for (const r of reviews) {
      const login = stripInvisibleUnicode(String(r?.user?.login || '')).trim();
      const loginKey = login.toLowerCase();
      const st = String(r?.state || '').toUpperCase();
      const reviewCommitId =
        typeof r?.commit_id === 'string' ? stripInvisibleUnicode(r.commit_id).trim().toLowerCase() : '';
      if (
        loginKey &&
        loginKey !== '__proto__' &&
        loginKey !== 'constructor' &&
        loginKey !== 'prototype' &&
        (st === 'APPROVED' || st === 'CHANGES_REQUESTED' || st === 'DISMISSED')
      ) {
        latestStateByUser[loginKey] = { login, state: st, commitId: reviewCommitId };
      }
    }
    const linkHeader = revRes.response.headers?.get?.('link') || '';
    nextRevUrl = parseNextLinkUrl(linkHeader, apiCheck.origin, reviewsPath);
  }
  if (nextRevUrl) {
    return {
      ok: false,
      skipped: false,
      reason: 'PR review pagination exceeded maximum safe page cap; refusing truncated approval evaluation.',
    };
  }
  const approvers = [];
  const changesRequestedBy = [];
  const staleApprovers = [];
  for (const entry of Object.values(latestStateByUser)) {
    if (entry.state === 'CHANGES_REQUESTED') {
      changesRequestedBy.push(entry.login);
    } else if (entry.state === 'APPROVED') {
      if (prHeadSha && entry.commitId && entry.commitId !== prHeadSha) {
        staleApprovers.push(entry.login);
      } else {
        approvers.push(entry.login);
      }
    }
  }

  return {
    ok: true,
    prMetadata: {
      number: prNumber,
      title: String(prJson?.title || ''),
      body: String(prJson?.body || ''),
      author: String(prJson?.user?.login || ''),
      approvers,
      changesRequestedBy,
      staleApprovers,
    },
  };
}

async function upsertPrComment({ env, token, body, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  const [ownerSeg, repoSeg] = repo.split('/');
  if (
    !SAFE_REPO_RE.test(repo) ||
    ownerSeg === '.' ||
    ownerSeg === '..' ||
    repoSeg === '.' ||
    repoSeg === '..'
  ) {
    return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  }
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) return { ok: false, skipped: true, reason: 'No pull request number found' };
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) return { ok: false, skipped: false, reason: apiCheck.reason };

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-releaseledger-github-action/${ACTION_VERSION}`,
  };

  const commentsPath = `${apiCheck.basePath}/repos/${repo}/issues/${prNumber}/comments`;
  let nextUrl = `${apiCheck.origin}${commentsPath}?per_page=100`;
  let existing = null;

  for (let page = 1; page <= GITHUB_API_MAX_PAGES && nextUrl; page += 1) {
    const listRes = await boundedGithubFetch(fetchImpl, nextUrl, { method: 'GET', headers });
    if (!listRes.ok) return { ok: false, skipped: false, reason: listRes.error };
    const listParsed = await readBoundedGithubJson(listRes.response);
    if (!listParsed.ok) return { ok: false, skipped: false, reason: listParsed.error };
    const comments = listParsed.data;
    if (Array.isArray(comments)) {
      const found = comments.find(
        (c) =>
          typeof c?.body === 'string' &&
          c.body.includes(PR_COMMENT_MARKER) &&
          Number.isInteger(c?.id) &&
          c.id > 0
      );
      if (found) {
        existing = found;
        break;
      }
    }
    const linkHeader = listRes.response.headers?.get?.('link') || '';
    nextUrl = parseNextLinkUrl(linkHeader, apiCheck.origin, commentsPath);
  }

  const upsertUrl = existing
    ? `${apiCheck.base}/repos/${repo}/issues/comments/${existing.id}`
    : `${apiCheck.origin}${commentsPath}`;
  const upsertMethod = existing ? 'PATCH' : 'POST';

  const writeRes = await boundedGithubFetch(fetchImpl, upsertUrl, {
    method: upsertMethod,
    headers,
    body: JSON.stringify({ body }),
  });
  if (!writeRes.ok) return { ok: false, skipped: false, reason: writeRes.error };
  await cancelResponseBody(writeRes.response);
  return { ok: true, updated: Boolean(existing), prNumber };
}

function readBoundedJsonFile(rawPath, cwd, env, maxBytes = 5 * 1024 * 1024) {
  const safePath = resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots: true });
  if (!safePath.ok) return safePath;
  const readRes = readBoundedUtf8FileSync(safePath.resolved, maxBytes);
  if (!readRes.ok) {
    return { ok: false, error: `Failed to read JSON file "${rawPath}": ${readRes.error}` };
  }
  try {
    return { ok: true, data: safeJsonParse(readRes.text) };
  } catch (err) {
    const reason = err?.code === 'ERR_JSON_DEPTH' ? 'JSON nesting depth exceeds maximum ceiling.' : 'Invalid JSON syntax.';
    return { ok: false, error: `Failed to parse JSON file "${rawPath}": ${reason}` };
  }
}

function validatePolicyFileObject(rawPolicy) {
  if (!rawPolicy || typeof rawPolicy !== 'object' || Array.isArray(rawPolicy)) {
    return { ok: false, error: 'policy-file must be a JSON object.' };
  }
  const unknownKeys = Object.keys(rawPolicy).filter((k) => !ALLOWED_POLICY_KEYS.has(k));
  if (unknownKeys.length > 0) {
    return {
      ok: false,
      error: `policy-file contains unknown top-level field(s): ${unknownKeys.join(', ')}. Supported fields: ${[...ALLOWED_POLICY_KEYS].join(', ')}.`,
    };
  }
  for (const strKey of ['owner', 'reason']) {
    if (rawPolicy[strKey] !== undefined && (typeof rawPolicy[strKey] !== 'string' || !rawPolicy[strKey].trim())) {
      return { ok: false, error: `policy-file field "${strKey}" must be a non-empty string.` };
    }
  }
  if (rawPolicy.expiresAt !== undefined) {
    if (typeof rawPolicy.expiresAt !== 'string' || !Number.isFinite(parseStrictIsoUtcMs(rawPolicy.expiresAt.trim()))) {
      return { ok: false, error: 'policy-file field "expiresAt" must be a valid ISO-8601 UTC/offset timestamp.' };
    }
  }

  const checkRuleId = (rawId, location) => {
    if (typeof rawId !== 'string' || !rawId.trim()) {
      return `${location} must be a non-empty rule ID string.`;
    }
    const norm = stripInvisibleUnicode(rawId).trim().toUpperCase();
    if (NON_WAIVABLE_RULES.has(norm)) {
      return `${location} references non-waivable rule "${norm}". Waivable rules: ${[...WAIVABLE_RULES].join(', ')}.`;
    }
    if (!WAIVABLE_RULES.has(norm)) {
      return `${location} references unknown or unsupported rule "${norm}". Waivable rules: ${[...WAIVABLE_RULES].join(', ')}.`;
    }
    return null;
  };

  if (rawPolicy.waivedRules !== undefined) {
    if (!Array.isArray(rawPolicy.waivedRules)) {
      return { ok: false, error: 'policy-file field "waivedRules" must be an array of waivable rule IDs.' };
    }
    for (let i = 0; i < rawPolicy.waivedRules.length; i += 1) {
      const err = checkRuleId(rawPolicy.waivedRules[i], `policy-file waivedRules[${i}]`);
      if (err) return { ok: false, error: err };
    }
  }

  if (rawPolicy.waivers !== undefined) {
    if (!Array.isArray(rawPolicy.waivers)) {
      return { ok: false, error: 'policy-file field "waivers" must be an array of waiver objects.' };
    }
    for (let i = 0; i < rawPolicy.waivers.length; i += 1) {
      const w = rawPolicy.waivers[i];
      if (!w || typeof w !== 'object' || Array.isArray(w)) {
        return { ok: false, error: `policy-file waivers[${i}] must be a JSON object.` };
      }
      const badKeys = Object.keys(w).filter((k) => !ALLOWED_WAIVER_KEYS.has(k));
      if (badKeys.length > 0) {
        return {
          ok: false,
          error: `policy-file waivers[${i}] contains unknown key(s): ${badKeys.join(', ')}. Supported keys: ${[...ALLOWED_WAIVER_KEYS].join(', ')}.`,
        };
      }
      const ruleVal = w.ruleId !== undefined ? w.ruleId : w.rule;
      const err = checkRuleId(ruleVal, `policy-file waivers[${i}].ruleId`);
      if (err) return { ok: false, error: err };
      for (const strKey of ['owner', 'reason']) {
        if (w[strKey] !== undefined && (typeof w[strKey] !== 'string' || !w[strKey].trim())) {
          return { ok: false, error: `policy-file waivers[${i}].${strKey} must be a non-empty string.` };
        }
      }
      if (w.expiresAt !== undefined) {
        if (typeof w.expiresAt !== 'string' || !Number.isFinite(parseStrictIsoUtcMs(w.expiresAt.trim()))) {
          return { ok: false, error: `policy-file waivers[${i}].expiresAt must be a valid ISO-8601 UTC/offset timestamp.` };
        }
      }
    }
  }

  return { ok: true, policy: rawPolicy };
}

/**
 * Executes RevClamp ReleaseLedger CI Gate end-to-end with pure injected I/O.
 */
export async function runReleaseLedgerAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const nowDate = io.nowDate === undefined ? new Date() : io.nowDate;
  const fetchImpl = io.fetchImpl || globalThis.fetch;

  const { maskLines, scrub, scrubJsonSerialized, addTransientScrubTokens } = buildSecretGuards(env, cwd);
  const logOut = [];
  const logErr = [];
  const scrubAny = (text) => {
    const pre = scrub(String(text ?? ''));
    const red = redactReleaseText(pre);
    if (red.rawSecrets.size > 0) addTransientScrubTokens(red.rawSecrets);
    return scrub(red.redactedText);
  };
  const pushOut = (line) => logOut.push(scrubAny(line));
  const pushWorkflowError = (msg, props = '') => {
    const safeMsg = escapeWorkflowData(scrubAny(msg));
    const safeProps = props ? ` ${props}` : '';
    logErr.push(scrubAny(`::error${safeProps}::${safeMsg}`));
  };
  const pushWorkflowWarning = (msg, props = '') => {
    const safeMsg = escapeWorkflowData(scrubAny(msg));
    const safeProps = props ? ` ${props}` : '';
    logOut.push(scrubAny(`::warning${safeProps}::${safeMsg}`));
  };
  const pushWorkflowErrorOut = (msg, props = '') => {
    const safeMsg = escapeWorkflowData(scrubAny(msg));
    const safeProps = props ? ` ${props}` : '';
    logOut.push(scrubAny(`::error${safeProps}::${safeMsg}`));
  };

  const finalize = (exitCode, outputs = {}, extra = {}) => {
    const cleanOutputs = {};
    for (const [k, v] of Object.entries(outputs)) {
      cleanOutputs[k] = scrubAny(String(v ?? ''));
    }
    if (env.GITHUB_OUTPUT) {
      let outFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_OUTPUT), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0) |
          (fs.constants.O_NONBLOCK || 0);
        outFd = fs.openSync(env.GITHUB_OUTPUT, appendFlags, 0o600);
        if (!fs.fstatSync(outFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(outFd, formatGithubOutputs(cleanOutputs, scrubAny), 'utf8');
      } catch (err) {
        pushWorkflowError(`Failed to write GITHUB_OUTPUT: ${err?.code || 'write error'}`);
        exitCode = 2;
      } finally {
        if (outFd !== -1) {
          try {
            fs.closeSync(outFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
    const allStdout = [...maskLines, ...logOut];
    return {
      exitCode,
      stdout: allStdout.length > 0 ? allStdout.join('\n') + '\n' : '',
      stderr: logErr.length > 0 ? logErr.join('\n') + '\n' : '',
      outputs: cleanOutputs,
      ...extra,
    };
  };

  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    pushWorkflowError('Invalid evaluation clock timestamp (INVALID_CLOCK).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Parse inputs
  const artifactsPathRaw = getActionInput(env, 'artifacts-path', '');
  const glob = getActionInput(env, 'glob', '');
  const maxFilesRaw = getActionInput(env, 'max-files', '');
  const maxFilesExplicit = maxFilesRaw !== '';
  const maxArtifactBytesRaw = getActionInput(env, 'max-artifact-bytes', String(DEFAULT_MAX_ARTIFACT_BYTES));
  const releaseVersion = getActionInput(env, 'release-version', '') || String(env.GITHUB_REF_NAME || '').trim();
  const commitSha = getActionInput(env, 'commit-sha', '') || String(env.GITHUB_SHA || '').trim();
  const environment = getActionInput(env, 'environment', 'production');
  const commitsFileRaw = getActionInput(env, 'commits-file', '');
  const prMetadataFileRaw = getActionInput(env, 'pr-metadata-file', '');
  const baselineManifestRaw = getActionInput(env, 'baseline-manifest', '');
  const requireTicketLink = parseBoolInput(getActionInput(env, 'require-ticket-link', 'false'), false);
  const requireApproval = parseBoolInput(getActionInput(env, 'require-approval', 'false'), false);
  const failOnPolicy = parseBoolInput(getActionInput(env, 'fail-on-policy', 'true'), true);
  const manifestOutRaw = getActionInput(env, 'manifest-out', '');
  const markdownOutRaw = getActionInput(env, 'markdown-out', '');
  const sarifOutRaw = getActionInput(env, 'sarif-file', '');
  const policyFileRaw = getActionInput(env, 'policy-file', '');
  const signingKeyFileRaw = getActionInput(env, 'signing-key-file', '');
  const writeSummary = parseBoolInput(getActionInput(env, 'write-summary', 'true'), true);
  const fetchPrMeta = parseBoolInput(getActionInput(env, 'fetch-pr-metadata', 'false'), false);
  const postPrComment = parseBoolInput(getActionInput(env, 'post-pr-comment', 'false'), false);
  const githubToken = getActionInput(env, 'github-token', '');

  if (!artifactsPathRaw) {
    pushWorkflowError('Missing required input "artifacts-path".');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (
    requireTicketLink === null ||
    requireApproval === null ||
    failOnPolicy === null ||
    writeSummary === null ||
    fetchPrMeta === null ||
    postPrComment === null
  ) {
    pushWorkflowError('Invalid boolean input value (expected true or false).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!/^\d+$/.test(maxArtifactBytesRaw)) {
    pushWorkflowError(`Invalid max-artifact-bytes "${maxArtifactBytesRaw}". Expected integer 1024..${HARD_MAX_ARTIFACT_BYTES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const maxArtifactBytes = Number(maxArtifactBytesRaw);
  if (!Number.isInteger(maxArtifactBytes) || maxArtifactBytes < 1024 || maxArtifactBytes > HARD_MAX_ARTIFACT_BYTES) {
    pushWorkflowError(`Invalid max-artifact-bytes "${maxArtifactBytesRaw}". Expected integer 1024..${HARD_MAX_ARTIFACT_BYTES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Optional Pro offline Ed25519 .lic verification (pinned key, zero env pubkey override)
  const licenseInline =
    getActionInput(env, 'license-key', '') ||
    String(env.REVCLAMP_LICENSE_KEY || '').trim() ||
    String(env.REVCLAVE_LICENSE_KEY || '').trim() ||
    String(env.RELEASELEDGER_LICENSE_JSON || '').trim();
  const licenseFile = getActionInput(env, 'license-file', '') || String(env.RELEASELEDGER_LICENSE_PATH || '').trim();
  const pubKey = io.publicKey || io.publicKeyPem || undefined;

  let proLicense = null;
  if (licenseFile || licenseInline) {
    let check;
    if (licenseFile) {
      const safeLic = resolveContainedReadPath(licenseFile, cwd, env, { allowTempRoots: true });
      if (!safeLic.ok) {
        pushWorkflowError(`License file path rejected: ${safeLic.error}`);
        return finalize(2, { passed: 'false', 'exit-code': '2' });
      }
      check = loadAndVerifyLicenseFile(safeLic.resolved, { nowDate, publicKey: pubKey });
    } else {
      check = verifyOfflineLicense(licenseInline, { nowDate, publicKey: pubKey });
    }
    if (!check.valid) {
      pushWorkflowError(`Pro license verification failed (${check.status}): ${check.error}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    proLicense = check;
    if (check.warning) pushWorkflowWarning(check.warning);
  }

  const activeTier = proLicense ? proLicense.claims.plan : 'free';
  if (maxFilesExplicit && !/^\d+$/.test(maxFilesRaw)) {
    pushWorkflowError(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  const maxFiles = maxFilesExplicit ? Number(maxFilesRaw) : proLicense ? DEFAULT_PRO_MAX_FILES : FREE_MAX_ARTIFACTS;
  if (!Number.isInteger(maxFiles) || maxFiles < 1 || maxFiles > HARD_MAX_FILES) {
    pushWorkflowError(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (!proLicense && maxFilesExplicit && maxFiles > FREE_MAX_ARTIFACTS) {
    pushWorkflowError(
      `Free tier is capped at <= ${FREE_MAX_ARTIFACTS} release artifacts (max-files ${maxFiles} rejected). Supply REVCLAMP_LICENSE_KEY, REVCLAVE_LICENSE_KEY, or license-file for Team Annual ($399/yr, up to 2,500 files) or Enterprise Annual ($999/yr, up to 5,000 files) fleets (${PRICING_URL}).`
    );
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Resolve and stream-hash release artifacts
  const safeArtifacts = resolveContainedReadPath(artifactsPathRaw, cwd, env, { allowTempRoots: true });
  if (!safeArtifacts.ok) {
    pushWorkflowError(safeArtifacts.error);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  const tierCap = proLicense ? VALID_PLANS[proLicense.claims.plan].maxFiles : FREE_MAX_ARTIFACTS;
  const effectiveMaxFiles = Math.min(maxFiles, tierCap);
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const rawRelPath = path.relative(realCwd, safeArtifacts.resolved).split(path.sep).join('/');
  const singleRelPath =
    !rawRelPath || rawRelPath === '..' || rawRelPath.startsWith('../') || path.isAbsolute(rawRelPath)
      ? path.basename(safeArtifacts.resolved)
      : rawRelPath;

  const hashRes = await hashReleaseArtifacts(safeArtifacts.resolved, {
    glob,
    maxFiles: effectiveMaxFiles,
    maxArtifactBytes,
    singleRelPath,
  });
  if (!hashRes.ok) {
    pushWorkflowError(hashRes.error);
    return finalize(hashRes.exitCode || 2, { passed: 'false', 'exit-code': String(hashRes.exitCode || 2), tier: activeTier });
  }
  if (hashRes.truncatedByDepth) {
    pushWorkflowError('Artifacts directory exceeds maximum safe scan depth (32); refusing incomplete release attestation.');
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (hashRes.truncatedByErrors) {
    pushWorkflowError('Artifacts directory contains unreadable entries; refusing incomplete release attestation.');
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (hashRes.truncatedByFiles || hashRes.truncated) {
    if (!proLicense && (!maxFilesExplicit || maxFiles >= FREE_MAX_ARTIFACTS)) {
      pushWorkflowError(
        `Free tier is capped at <= ${FREE_MAX_ARTIFACTS} release artifacts (directory exceeds cap). Provide an offline Team Annual ($399/yr, up to 2,500 files) or Enterprise Annual ($999/yr, up to 5,000 files) .lic; see ${PRICING_URL}.`
      );
    } else if (proLicense && (!maxFilesExplicit || maxFiles >= tierCap)) {
      if (proLicense.claims.plan === 'team') {
        pushWorkflowError(
          `Team Pro tier is capped at <= ${tierCap} release artifacts (directory exceeds cap). Upgrade to Enterprise Annual ($999/yr, up to 5,000 files) at ${PRICING_URL} or narrow glob to attest all release artifacts.`
        );
      } else {
        pushWorkflowError(
          `Enterprise Pro tier is capped at <= ${tierCap} release artifacts per attestation run (directory exceeds cap). Narrow glob or split release bundles across attestation runs.`
        );
      }
    } else {
      pushWorkflowError(
        `Artifact directory exceeds configured max-files limit (${effectiveMaxFiles} files; truncated). Increase max-files or narrow glob to attest all release artifacts.`
      );
    }
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }
  if (!proLicense && hashRes.scannedFiles > FREE_MAX_ARTIFACTS) {
    pushWorkflowError(
      `Free tier is capped at <= ${FREE_MAX_ARTIFACTS} release artifacts (directory exceeds cap). Provide an offline Team Annual ($399/yr, up to 2,500 files) or Enterprise Annual ($999/yr, up to 5,000 files) .lic; see ${PRICING_URL}.`
    );
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Scrub artifact discovery notices (for example skipped symlink paths) BEFORE any output
  const cleanNotices = (hashRes.notices || []).map((n) => stripBidiControls(scrubAny(n)));

  // Load optional commits, PR metadata, and baseline manifest files
  let commits = [];
  let prMetadata = null;
  if (commitsFileRaw) {
    const cRes = readBoundedJsonFile(commitsFileRaw, cwd, env);
    if (!cRes.ok) {
      pushWorkflowError(cRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const isPlainObj = (v) => Boolean(v && typeof v === 'object' && !Array.isArray(v));
    if (Array.isArray(cRes.data)) {
      if (cRes.data.some((item) => !isPlainObj(item))) {
        pushWorkflowError('commits-file array entries must all be JSON objects.');
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      commits = cRes.data;
    } else if (isPlainObj(cRes.data)) {
      if (cRes.data.commits !== undefined) {
        if (!Array.isArray(cRes.data.commits) || cRes.data.commits.some((item) => !isPlainObj(item))) {
          pushWorkflowError('commits-file field "commits" must be an array of JSON objects.');
          return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
        }
        commits = cRes.data.commits;
      }
      if (cRes.data.pullRequest !== undefined) {
        if (!isPlainObj(cRes.data.pullRequest)) {
          pushWorkflowError('commits-file field "pullRequest" must be a JSON object.');
          return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
        }
        prMetadata = cRes.data.pullRequest;
      }
    } else {
      pushWorkflowError('commits-file must be a JSON array or object.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }

  if (prMetadataFileRaw) {
    const pRes = readBoundedJsonFile(prMetadataFileRaw, cwd, env);
    if (!pRes.ok) {
      pushWorkflowError(pRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    if (!pRes.data || typeof pRes.data !== 'object' || Array.isArray(pRes.data)) {
      pushWorkflowError('pr-metadata-file must be a JSON object.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    prMetadata = pRes.data;
  }

  if (fetchPrMeta) {
    if (!githubToken) {
      pushWorkflowError('Input "fetch-pr-metadata" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const apiPr = await fetchPrMetadataFromApi({ env, token: githubToken, fetchImpl });
    if (apiPr.ok) {
      prMetadata = apiPr.prMetadata;
    } else if (requireApproval) {
      pushWorkflowError(`PR metadata fetch failed while require-approval is true: ${apiPr.reason}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    } else if (!apiPr.skipped) {
      pushWorkflowWarning(`PR metadata fetch failed: ${apiPr.reason}`);
    }
  }

  let baselineManifest = null;
  if (baselineManifestRaw) {
    const bRes = readBoundedJsonFile(baselineManifestRaw, cwd, env);
    if (!bRes.ok) {
      pushWorkflowError(bRes.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    if (!bRes.data || typeof bRes.data !== 'object' || Array.isArray(bRes.data) || !Array.isArray(bRes.data.artifacts)) {
      pushWorkflowError('Baseline manifest must be a JSON object with an "artifacts" array.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    const seenBaselinePaths = new Set();
    for (let i = 0; i < bRes.data.artifacts.length; i += 1) {
      const entry = bRes.data.artifacts[i];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        pushWorkflowError(`Baseline manifest artifacts[${i}] must be a JSON object.`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const entryPath = typeof entry.path === 'string' ? stripInvisibleUnicode(entry.path).trim() : '';
      const entrySha = typeof entry.sha256 === 'string' ? stripInvisibleUnicode(entry.sha256).trim() : '';
      if (!entryPath || !/^[a-f0-9]{64}$/i.test(entrySha)) {
        pushWorkflowError(`Baseline manifest artifacts[${i}] must define non-empty "path" and 64-hex "sha256".`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      if (seenBaselinePaths.has(entryPath)) {
        pushWorkflowError(`Baseline manifest contains duplicate artifact path "${entryPath}".`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      seenBaselinePaths.add(entryPath);
    }
    baselineManifest = bRes.data;
  }

  // Check Pro-only enterprise features (RL-007 if requested without valid Pro offline .lic)
  let proPolicy = null;
  let signingPrivateKey = null;
  let proFeatureViolation = null;

  if ((policyFileRaw || signingKeyFileRaw) && !proLicense) {
    proFeatureViolation =
      'Pro offline Team/Enterprise license required for policy-file waivers or org Ed25519 attestation signing (RL-007).';
  } else {
    if (policyFileRaw) {
      const polRes = readBoundedJsonFile(policyFileRaw, cwd, env, 1024 * 1024);
      if (!polRes.ok) {
        pushWorkflowError(polRes.error);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const polCheck = validatePolicyFileObject(polRes.data);
      if (!polCheck.ok) {
        pushWorkflowError(polCheck.error);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      proPolicy = polCheck.policy;
    }
    if (signingKeyFileRaw) {
      const safeKey = resolveContainedReadPath(signingKeyFileRaw, cwd, env, { allowTempRoots: true });
      if (!safeKey.ok) {
        pushWorkflowError(`Signing key file path rejected: ${safeKey.error}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      const keyRead = readBoundedUtf8FileSync(safeKey.resolved, 65536);
      if (!keyRead.ok) {
        pushWorkflowError(`Failed to load signing-key-file: ${keyRead.error}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
      }
      signingPrivateKey = keyRead.text;
    }
  }

  // Build deterministic canonical attestation & evaluate RL-001..RL-007 (pre-serialization scrubbing)
  let attestation;
  try {
    attestation = buildReleaseAttestation({
      artifacts: hashRes.artifacts,
      baselineManifest,
      commits,
      commitSha,
      environment,
      hasProLicense: Boolean(proLicense),
      prMetadata,
      proFeatureViolation,
      proPolicy,
      releaseVersion,
      repository: String(env.GITHUB_REPOSITORY || '').trim(),
      requireApproval,
      requireTicketLink,
      scrubSecret: scrub,
      signingPrivateKey,
      skippedEntries: hashRes.skippedEntries || [],
      timestampUtc: nowDate.toISOString(),
    });
  } catch (err) {
    pushWorkflowError(`Attestation build failed: ${err?.message || err}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
  }

  // Register scrubbed metadata secrets for active zero-echo redaction (WITHOUT emitting ::add-mask:: for them)
  addTransientScrubTokens(attestation.rawSecrets);

  if (Array.isArray(attestation.expiredWaivers) && attestation.expiredWaivers.length > 0) {
    const expiredIds = [...new Set(attestation.expiredWaivers.map((w) => w.ruleId))].join(', ');
    cleanNotices.push(`Ignored ${attestation.expiredWaivers.length} expired policy waiver(s) (${expiredIds}).`);
  }

  const licenseBanner = proLicense
    ? `${proLicense.claims.plan.toUpperCase()} (${proLicense.claims.org}, ${proLicense.claims.seats} seats)`
    : `Free Core (<= ${FREE_MAX_ARTIFACTS} artifacts; optional offline .lic unlocks up to 5,000 artifacts + org Ed25519 signing)`;

  pushOut(formatTerminal(attestation, licenseBanner, cleanNotices).trimEnd());

  let emittedAnnotations = 0;
  for (const v of attestation.violations) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const titleProp = escapeWorkflowProperty(scrubAny(`ReleaseLedger ${v.ruleId}`));
    pushWorkflowErrorOut(`[${v.control}] (${v.target}): ${v.message}`, `title=${titleProp}`);
    emittedAnnotations += 1;
  }

  let emittedNoticeAnnotations = 0;
  for (const notice of cleanNotices) {
    if (emittedNoticeAnnotations >= MAX_ANNOTATIONS) break;
    const titleProp = escapeWorkflowProperty('ReleaseLedger ScanNotice');
    pushWorkflowWarning(notice, `title=${titleProp}`);
    emittedNoticeAnnotations += 1;
  }

  // Prepare Markdown attestation pack (scrub BEFORE escape & truncate)
  const markdownPack = buildSafeMarkdownReport(attestation, {
    maxBytes: MAX_STEP_SUMMARY_BYTES,
    includeMarker: false,
    tier: activeTier,
    notices: cleanNotices,
    scrub: scrubAny,
  });

  // Write requested output files via O_NOFOLLOW + try/catch (syntax-safe JSON defense-in-depth scrub)
  const writtenFiles = { manifest: '', markdown: '', sarif: '' };
  if (manifestOutRaw) {
    const p = resolveSafeWritePath(manifestOutRaw, cwd, env);
    if (!p.ok) {
      pushWorkflowError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, attestation.canonicalJson, scrubJsonSerialized);
      writtenFiles.manifest = manifestOutRaw;
    } catch (err) {
      pushWorkflowError(`Failed to write manifest "${manifestOutRaw}": ${err?.code || 'write error'}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }
  if (markdownOutRaw) {
    const p = resolveSafeWritePath(markdownOutRaw, cwd, env);
    if (!p.ok) {
      pushWorkflowError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, markdownPack, scrubAny);
      writtenFiles.markdown = markdownOutRaw;
    } catch (err) {
      pushWorkflowError(`Failed to write markdown pack "${markdownOutRaw}": ${err?.code || 'write error'}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }
  if (sarifOutRaw) {
    const p = resolveSafeWritePath(sarifOutRaw, cwd, env);
    if (!p.ok) {
      pushWorkflowError(p.error);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatSarif(attestation, ACTION_VERSION, { scrub: scrubAny }), scrubJsonSerialized);
      writtenFiles.sarif = sarifOutRaw;
    } catch (err) {
      pushWorkflowError(`Failed to write SARIF file "${sarifOutRaw}": ${err?.code || 'write error'}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
  }

  let summaryMarkdown = '';
  if (writeSummary) {
    summaryMarkdown = markdownPack;
    if (env.GITHUB_STEP_SUMMARY) {
      let sumFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_STEP_SUMMARY), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0) |
          (fs.constants.O_NONBLOCK || 0);
        sumFd = fs.openSync(env.GITHUB_STEP_SUMMARY, appendFlags, 0o600);
        if (!fs.fstatSync(sumFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(sumFd, summaryMarkdown, 'utf8');
      } catch (err) {
        pushWorkflowWarning(`Could not write GITHUB_STEP_SUMMARY: ${err?.code || 'write error'}`);
      } finally {
        if (sumFd !== -1) {
          try {
            fs.closeSync(sumFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
  }

  let prCommentBody = null;
  if (postPrComment) {
    if (!githubToken) {
      pushWorkflowError('Input "post-pr-comment" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', tier: activeTier });
    }
    prCommentBody = buildSafeMarkdownReport(attestation, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: activeTier,
      notices: cleanNotices,
      scrub: scrubAny,
    });
    const prRes = await upsertPrComment({ env, token: githubToken, body: prCommentBody, fetchImpl });
    if (!prRes.ok && !prRes.skipped) {
      pushWorkflowWarning(`PR comment upsert failed: ${prRes.reason}`);
    }
  }

  const finalExitCode = attestation.passed ? 0 : failOnPolicy ? 1 : 0;
  return finalize(
    finalExitCode,
    {
      passed: attestation.passed ? 'true' : 'false',
      'exit-code': String(finalExitCode),
      tier: activeTier,
      'release-version': attestation.manifest.releaseVersion,
      'commit-sha': attestation.manifest.commitSha,
      'artifact-count': String(attestation.artifacts.length),
      'manifest-sha256': attestation.manifestSha256,
      'ticket-count': String(attestation.tickets.length),
      tickets: attestation.tickets.join(','),
      'violation-count': String(attestation.violations.length),
      'manifest-out': writtenFiles.manifest,
      'markdown-out': writtenFiles.markdown,
      'sarif-file': writtenFiles.sarif,
    },
    { summaryMarkdown, prCommentBody, attestation }
  );
}
