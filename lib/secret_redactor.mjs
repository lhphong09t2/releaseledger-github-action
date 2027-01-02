/**
 * Strictly Linear O(n) Zero-Echo Secret Redactor for Release Attestation Metadata.
 *
 * Designed specifically for commit messages, PR titles/bodies, release notes, and file paths:
 * - Zero false positives on plain English prose ("Basic authentication is disabled",
 *   "Basic incompatibilities", "Bearer authentication", "BASIC AUTHENTICATION").
 * - Catches real Basic base64 credentials (including short "Basic dXNlcjpwYXNz" decoding to user:pass),
 *   Authorization: Basic/Bearer headers, JWTs, PEM/PuTTY private keys (short-circuiting truncated PEMs),
 *   AWS/GitHub/Atlassian/Stripe/Slack tokens, URL userinfo & query secrets, and KV secrets.
 * - Prototype-pollution-safe JSON helper included for shared parsing.
 */

export const MAX_JSON_DEPTH = 128;
export const MAX_FINDINGS_PER_FILE = 500;
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const INVISIBLE_UNICODE_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]/u;
const INVISIBLE_UNICODE_GLOBAL_RE = /[\p{Cf}\u00AD\u034F\u180E\u200B-\u200F\u2060\uFEFF]+/gu;
export const BIDI_CONTROL_RE = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const UNSAFE_CONTROL_AND_SURROGATE_RE =
  /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

const PEM_DASH = '-----';
const PEM_WS = '(?:\\s|\\\\[rn])+';
const PEM_WS_OPT = '(?:\\s|\\\\[rn])*';
const PEM_WORD = '[A-Z0-9_]{1,24}(?:-[A-Z0-9_]{1,12}){0,2}';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN${PEM_WS}(?:${PEM_WORD}${PEM_WS}){0,4}PRIVATE(?:\\s|\\\\[rn]|[_-])+KEY(?:${PEM_WS}${PEM_WORD}){0,3}${PEM_WS_OPT}${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END${PEM_WS}(?:${PEM_WORD}${PEM_WS}){0,4}PRIVATE(?:\\s|\\\\[rn]|[_-])+KEY(?:${PEM_WS}${PEM_WORD}){0,3}${PEM_WS_OPT}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:[^\\r\\n]*'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;

const URL_SCHEMES = new Set([
  'http',
  'https',
  'postgres',
  'postgresql',
  'mysql',
  'mongodb',
  'mongodb+srv',
  'redis',
  'rediss',
  'amqp',
  'amqps',
  'ftp',
  'sftp',
]);
const URL_STOP_CHARS = new Set([' ', '\t', '\r', '\n', '"', "'", '<', '>', ')', ']', '}']);
const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'api_key',
  'apikey',
  'secret',
  'client_secret',
  'auth',
  'authorization',
  'password',
  'passwd',
  'sig',
  'signature',
  'jwt',
  'session',
  'x-amz-security-token',
  'x-amz-signature',
]);
const SAS_SEGMENT_RE = /[^\s"'<>#]+/g;
const SAS_SV_RE = /(?:^|[?&:=])sv=\d{4}-\d{2}-\d{2}(?:&|$)/i;
const SAS_SIG_RE = /(?:^|[?&:=])sig=([^&\s"'<>#\r\n]{6,512})/i;

export function stripInvisibleUnicode(raw) {
  const s = toSafeString(raw);
  if (!INVISIBLE_UNICODE_RE.test(s)) return s;
  return s.replace(INVISIBLE_UNICODE_GLOBAL_RE, '');
}

export function stripBidiControls(raw) {
  return toSafeString(raw).replace(BIDI_CONTROL_RE, '');
}

export function stripControlAndSurrogates(raw) {
  return toSafeString(raw).replace(UNSAFE_CONTROL_AND_SURROGATE_RE, '');
}

export function hasPathTraversalSegment(rawPath) {
  const s = toSafeString(rawPath);
  if (!s || s.includes('\0')) return true;
  const decoded = safePercentDecodeBounded(s, 3);
  if (decoded.includes('\0')) return true;
  const norm = decoded.replace(/\\/g, '/');
  if (norm.startsWith('/') || /^[A-Za-z]:/.test(norm) || /^file:\/\//i.test(norm)) {
    return true;
  }
  for (const seg of norm.split('/')) {
    if (stripInvisibleUnicode(seg).trim() === '..') return true;
  }
  return false;
}

export function isBinaryOrNonUtf8Buffer(rawBytes) {
  const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes || []);
  if (bytes.length >= 2) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return true;
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return true;
  }
  if (bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0xfe && bytes[3] === 0xff) {
    return true;
  }
  if (bytes.includes(0)) return true;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return false;
  } catch {
    return true;
  }
}

export function safePercentDecodeBounded(raw, maxPasses = 2) {
  let cur = toSafeString(raw);
  for (let pass = 0; pass < maxPasses; pass += 1) {
    if (!cur.includes('%')) break;
    const len = cur.length;
    let out = '';
    let i = 0;
    let changed = false;
    while (i < len) {
      if (cur.charCodeAt(i) === 37 && i + 2 < len) {
        const bytes = [];
        let j = i;
        while (j + 2 < len && cur.charCodeAt(j) === 37) {
          const hex = cur.slice(j + 1, j + 3);
          if (!/^[0-9A-Fa-f]{2}$/.test(hex)) break;
          bytes.push(parseInt(hex, 16));
          j += 3;
        }
        if (bytes.length > 0) {
          try {
            out += new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bytes));
            changed = true;
          } catch {
            out += cur.slice(i, j);
          }
          i = j;
          continue;
        }
      }
      out += cur[i];
      i += 1;
    }
    if (!changed) break;
    cur = out;
  }
  return cur;
}

function safeUnicodeUnescape(raw) {
  const s = toSafeString(raw);
  if (!s.includes('\\u')) return s;
  return s.replace(/\\u([0-9A-Fa-f]{4})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function stripInvisibleWithMap(text) {
  const out = [];
  const mapStart = [];
  const mapEnd = [];
  let cursor = 0;
  INVISIBLE_UNICODE_GLOBAL_RE.lastIndex = 0;
  let m;
  while ((m = INVISIBLE_UNICODE_GLOBAL_RE.exec(text)) !== null) {
    for (let i = cursor; i < m.index; i += 1) {
      out.push(text[i]);
      mapStart.push(i);
      mapEnd.push(i + 1);
    }
    cursor = m.index + m[0].length;
  }
  for (let i = cursor; i < text.length; i += 1) {
    out.push(text[i]);
    mapStart.push(i);
    mapEnd.push(i + 1);
  }
  return { text: out.join(''), mapStart, mapEnd };
}

function redactInvisibleObfuscatedTokens(text, state) {
  const norm = stripInvisibleWithMap(text);
  const rules = [
    ['PEM_PRIVATE_KEY', PEM_BEGIN_RE, '[REDACTED_PRIVATE_KEY]', true],
    ['AWS_ACCESS_KEY', AWS_KEY_RE, '[REDACTED_AWS_KEY]', false],
    ['AWS_SECRET_KEY', AWS_SECRET_ACCESS_KEY_RE, '[REDACTED_SECRET]', false],
    ['GITHUB_TOKEN', GITHUB_TOK_RE, '[REDACTED_GITHUB_TOKEN]', false],
    ['ATLASSIAN_TOKEN', ATLASSIAN_TOK_RE, '[REDACTED_ATLASSIAN_TOKEN]', false],
    ['STRIPE_KEY', STRIPE_KEY_RE, '[REDACTED_STRIPE_KEY]', false],
    ['SLACK_TOKEN', SLACK_TOK_RE, '[REDACTED_SLACK_TOKEN]', false],
    ['JWT_TOKEN', JWT_RE, '[REDACTED_JWT]', false],
  ];
  const replacements = [];
  for (const [ruleName, re, label, isPem] of rules) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(norm.text)) !== null) {
      const ns = m.index;
      let ne = ns + m[0].length;
      if (isPem) {
        PEM_END_RE.lastIndex = ne;
        const endM = PEM_END_RE.exec(norm.text);
        ne = endM ? endM.index + endM[0].length : norm.text.length;
      }
      if (ns >= norm.mapStart.length || ne <= ns) continue;
      const origStart = norm.mapStart[ns];
      const origEnd = norm.mapEnd[ne - 1];
      const rawSlice = text.slice(origStart, origEnd);
      const normSlice = norm.text.slice(ns, ne);
      if (rawSlice === normSlice) continue;
      replacements.push({ start: origStart, end: origEnd, label, ruleName, rawSlice, normSlice });
    }
  }
  if (replacements.length === 0) return text;
  replacements.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged = [];
  let lastEnd = -1;
  for (const rep of replacements) {
    if (rep.start < lastEnd) continue;
    merged.push(rep);
    lastEnd = rep.end;
  }
  const parts = [];
  let cursor = 0;
  for (const rep of merged) {
    if (rep.start > cursor) parts.push(text.slice(cursor, rep.start));
    parts.push(rep.label);
    cursor = rep.end;
    state.rawSecrets.add(rep.rawSlice);
    state.rawSecrets.add(rep.normSlice);
    state.matchedRules.add(rep.ruleName);
    state.redactionCount += 1;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.join('');
}

const AWS_KEY_RE = new RegExp(`(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`, 'g');
const AWS_SECRET_ACCESS_KEY_RE =
  /(?<![A-Za-z0-9_])aws_?secret_?(?:access_?)?key["']?[\t ]*[:=][\t ]*["']?([A-Za-z0-9/+=]{20,80})["']?(?![A-Za-z0-9/+=])/gi;
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])|${['github', '_pat_'].join('')}[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,512}(?![A-Za-z0-9._:+/-])`, 'g');
const STRIPE_KEY_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')}|${['wh', 'sec_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])`,
  'g'
);
const SLACK_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['xo', 'x'].join('')}[baprs]-[A-Za-z0-9-]{16,255})(?![A-Za-z0-9-])`, 'g');
const LIVE_VENDOR_PREFIX_RE = new RegExp(
  `(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')}|${['wh', 'sec_'].join('')}|${['AK', 'IA'].join('')}[0-9A-Z]{8,}|${['AS', 'IA'].join('')}[0-9A-Z]{8,}|(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_|${['github', '_pat_'].join('')}|${['xo', 'x'].join('')}[baprs]-|${['AT', 'ATT3x'].join('')}|eyJ[A-Za-z0-9_-]{8,4096}\\.eyJ|${PEM_DASH}BEGIN${PEM_WS}(?:${PEM_WORD}${PEM_WS}){0,3}PRIVATE|${['PuTTY', '-User-Key-File-'].join('')})`,
  'i'
);
const JWT_RE = /(?<![0-9A-Za-z_-])eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{12,8192}(?![0-9A-Za-z_-])/g;

// Match candidate Basic and Bearer (>=8 chars) tokens with optional Authorization: header prefix;
// filter out plain English prose via strict structural & Base64 credential verification below.
const BASIC_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Basic)[\t ]+([A-Za-z0-9+/=]{8,}\.*)(?![A-Za-z0-9._~+/=-])/gi;
const BEARER_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Bearer)[\t ]+([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])/gi;

const KV_KEY_HEAD_RE =
  /(?<![A-Za-z0-9_.-])(?:["']?[A-Za-z0-9_.-]{0,128}(?:api_?key|secret(?:_?key)?|access_?key|client_?secret|(?:auth_|access_|refresh_|id_)?token|private_?key|webhook_?secret|db_?pass(?:word)?|password|passwd|pwd)[A-Za-z0-9_.-]{0,64}["']?[\t ]*[:=][\t ]*)/gi;
const KV_FAST_KEYWORD_RE = /(?:key|secret|token|pass(?:word|wd)|pwd)/i;
const KV_UNQUOTED_STOP = new Set([' ', '\t', '\r', '\n', '"', "'", ',', ';', '{', '}', '[', ']']);
const KV_SECRET_EXACT_SEGMENTS = new Set([
  'apikey',
  'secret',
  'secretkey',
  'accesskey',
  'clientsecret',
  'token',
  'authtoken',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'privatekey',
  'webhooksecret',
  'dbpass',
  'dbpassword',
  'password',
  'passwd',
  'pwd',
]);
const KV_COLON_PROSE_DESCRIPTORS = new Set([
  'required',
  'optional',
  'enabled',
  'disabled',
  'managed',
  'rotated',
  'deprecated',
  'enforced',
  'supported',
  'unsupported',
  'configured',
  'unconfigured',
  'removed',
  'updated',
  'added',
  'fixed',
  'ignored',
  'skipped',
  'pending',
  'active',
  'inactive',
  'valid',
  'invalid',
  'verified',
  'unverified',
  'present',
  'absent',
  'missing',
  'available',
  'unavailable',
  'encrypted',
  'hashed',
  'salted',
  'redacted',
  'masked',
  'hidden',
  'public',
  'private',
  'internal',
  'external',
  'default',
  'custom',
  'automatic',
  'manual',
  'legacy',
  'modern',
  'strict',
  'relaxed',
  'expired',
  'revoked',
  'unknown',
  'unlimited',
  'restricted',
]);
const TECH_PROSE_TOKEN_RE =
  /^(?:oauth2?(?:\.\d+)?|openid(?:\d(?:\.\d+)?)?|oidc(?:\d(?:\.\d+)?)?|pkce|saml2?(?:\.\d+)?|base64(?:url|std)?|b64url|sha-?(?:1|224|256|384|512)|utf-?(?:8|16|32)(?:le|be)?|http(?:s)?\/?[123](?:\.\d+)?|tls-?1(?:\.[0-3])?|ssl-?[23](?:\.0)?|rfc-?\d{3,5}|iso-?\d{4,5}|cve-\d{4}-\d{4,7}|cwe-\d{1,5}|aes-?(?:128|192|256)(?:-[a-z0-9]+)?|rsa-?\d{3,4}|ed25519|x25519|ecdsa|pkcs#?(?:1|5|7|8|11|12)|x\.?509|webauthn|passkeys?|argon2(?:i|d|id)?|pbkdf2|bcrypt|scrypt|hmac-?sha\d+|spdx|slsa|sarif|v\d+(?:\.\d+){1,2})$/i;
const KV_TICKET_KEY_RE = /^[A-Z][A-Z0-9]{1,9}-\d{1,7}$/;

function isSecretKvKeyName(rawKey) {
  const cleaned = toSafeString(rawKey).trim().replace(/^["']|["']$/g, '');
  if (!cleaned) return false;
  const spaced = cleaned
    .replace(/[_.-]+/g, ' ')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2');
  const rawSegs = spaced.toLowerCase().split(/\s+/).filter(Boolean);
  if (rawSegs.length === 0) return false;
  const segs = rawSegs.map((s) => s.replace(/\d+$/, '') || s);
  for (let i = 0; i < segs.length; i += 1) {
    if (KV_SECRET_EXACT_SEGMENTS.has(segs[i])) return true;
    if (i + 1 < segs.length && KV_SECRET_EXACT_SEGMENTS.has(segs[i] + segs[i + 1])) return true;
  }
  return false;
}

function measureJsonDepth(value, maxAllowed = MAX_JSON_DEPTH) {
  if (value === null || value === undefined || typeof value !== 'object') return 0;
  const stack = [{ node: value, depth: 1 }];
  let maxDepth = 1;
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) maxDepth = depth;
    if (depth > maxAllowed) return depth;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const child = node[i];
        if (child !== null && typeof child === 'object') {
          stack.push({ node: child, depth: depth + 1 });
        }
      }
    } else {
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length; i += 1) {
        const child = node[keys[i]];
        if (child !== null && typeof child === 'object') {
          stack.push({ node: child, depth: depth + 1 });
        }
      }
    }
  }
  return maxDepth;
}

function assertRawJsonDepthWithinLimit(raw, maxAllowed = MAX_JSON_DEPTH) {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 92) {
        escaped = true;
      } else if (ch === 34) {
        inString = false;
      }
      continue;
    }
    if (ch === 34) {
      inString = true;
    } else if (ch === 123 || ch === 91) {
      depth += 1;
      if (depth > maxAllowed) {
        const err = new Error(`JSON nesting depth exceeds maximum ceiling (${maxAllowed}).`);
        err.code = 'ERR_JSON_DEPTH';
        throw err;
      }
    } else if (ch === 125 || ch === 93) {
      depth = Math.max(0, depth - 1);
    }
  }
}

export function safeJsonParse(rawText) {
  const raw = toSafeString(rawText);
  assertRawJsonDepthWithinLimit(raw, MAX_JSON_DEPTH);
  const parsed = JSON.parse(raw, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) return undefined;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const clean = Object.create(null);
      for (const k of Object.keys(value)) {
        if (!DANGEROUS_KEYS.has(k)) clean[k] = value[k];
      }
      return clean;
    }
    return value;
  });
  if (measureJsonDepth(parsed, MAX_JSON_DEPTH) > MAX_JSON_DEPTH) {
    const err = new Error(`JSON nesting depth exceeds maximum ceiling (${MAX_JSON_DEPTH}).`);
    err.code = 'ERR_JSON_DEPTH';
    throw err;
  }
  return parsed;
}

function toSafeString(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
  try {
    return Object.prototype.toString.call(v) === '[object Object]' ? JSON.stringify(v) : String(v);
  } catch {
    return '';
  }
}

function stripTrailingDots(input) {
  const s = toSafeString(input);
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 46) end -= 1;
  return { clean: s.slice(0, end), dots: s.slice(end) };
}

function isTemplateEnvPlaceholder(val) {
  const v = stripInvisibleUnicode(val).trim();
  if (!v) return true;
  if (LIVE_VENDOR_PREFIX_RE.test(v)) return false;
  if (/^\$\{\{[^{}]{1,120}\}\}$/.test(v) || /^\{\{[^{}]{1,120}\}\}$/.test(v) || /^\$\{[^{}\s]{1,120}\}$/.test(v)) return true;
  if (/^\$[A-Z_][A-Z0-9_]{1,80}$/.test(v)) return true;
  if (/^<[^<>\r\n]{1,80}>$/.test(v) || /^\[REDACTED(?:[:_][A-Z0-9_]+)?\]$/i.test(v) || /^\*{3,}$/.test(v)) return true;
  return false;
}

function isPlaceholder(val) {
  const v = stripInvisibleUnicode(val).trim();
  if (!v) return true;
  if (LIVE_VENDOR_PREFIX_RE.test(v)) return false;
  if (isTemplateEnvPlaceholder(v)) return true;
  if (/^(?:YOUR|REPLACE_WITH|INSERT|ENTER)_[A-Z_]{2,64}$/.test(v)) return true;
  if (
    /^(?:PLACEHOLDER|CHANGEME|CHANGE_ME|REPLACE_ME|DUMMY|FAKE|EXAMPLE|TEST|TODO|TBD|NONE|NULL|TRUE|FALSE|UNDEFINED)$/i.test(
      v
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Verifies whether a token following "Basic " is a real Base64 credential vs plain English prose.
 * Guarantees 0 false positives on "Basic authentication is disabled", "Basic incompatibilities",
 * and "BASIC AUTHENTICATION" while catching "Basic dXNlcjpwYXNz", explicit "Authorization: Basic ...",
 * and real opaque Base64 credentials.
 */
export function isRealBasicCredential(tok, hasAuthHeader = false) {
  if (!tok || isPlaceholder(tok)) return false;
  if (hasAuthHeader) return true;
  // 1. Check valid Base64 decoding to printable ASCII user:pass (contains ':')
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(tok) && tok.length % 4 === 0 && tok.length <= 1024) {
    try {
      const decoded = Buffer.from(tok, 'base64').toString('utf8');
      if (decoded.includes(':') && /^[\x20-\x7E]{3,512}$/.test(decoded)) {
        return true;
      }
    } catch {
      // fall through
    }
  }
  // 2. Pure alphabetic words or technical standards/encodings (e.g. "authentication", "Base64Url", "OAuth2.0") are prose
  if (/^[A-Za-z]+$/.test(tok)) return false;
  if (TECH_PROSE_TOKEN_RE.test(tok)) return false;
  // 3. Require explicit Base64 credential shape (digit or +/= and >= 12 chars or explicit Base64 punctuation)
  if (!/[0-9+/=]/.test(tok) || !/[A-Za-z]/.test(tok)) return false;
  if (/[+/=]/.test(tok)) return tok.length >= 8;
  return tok.length >= 12;
}

/**
 * Verifies whether a token following "Bearer " is a real credential vs plain English prose.
 * Guarantees 0 false positives on "Bearer authentication", "Bearer authorization", "Bearer OAuth2.0", etc.
 */
export function isRealBearerCredential(tok, hasAuthHeader = false) {
  const { clean } = stripTrailingDots(tok);
  if (!clean || clean.length < 8 || isPlaceholder(clean)) return false;
  if (hasAuthHeader) return true;
  if (TECH_PROSE_TOKEN_RE.test(clean)) return false;
  // Pure single-case or TitleCase English words are NEVER Bearer tokens
  if (/^[A-Za-z]+$/.test(clean)) {
    const isSingleCaseOrTitle =
      clean === clean.toLowerCase() || clean === clean.toUpperCase() || /^[A-Z][a-z]+$/.test(clean);
    if (isSingleCaseOrTitle) return false;
    return clean.length >= 12;
  }
  if (/^[A-Za-z]+(?:-[A-Za-z]+)+$/.test(clean)) {
    const segs = clean.split('-');
    if (segs.every((seg) => /^[a-z]+$|^[A-Z]+$|^[A-Z][a-z]+$/.test(seg))) {
      return false;
    }
  }
  // Real Bearer tokens contain digits or token punctuation (., _, -, ~, +, /, =)
  return /[0-9._~+/=-]/.test(clean);
}

function redactPemBlocks(text, state) {
  if (!text.includes(PEM_DASH) && !/putty|proc-type/i.test(text)) return text;
  let out = text;
  if (out.includes(PEM_DASH)) {
    PEM_BEGIN_RE.lastIndex = 0;
    PEM_END_RE.lastIndex = 0;
    let nextEnd = PEM_END_RE.exec(out);
    let cursor = 0;
    const parts = [];
    let matched = false;
    let m;

    while ((m = PEM_BEGIN_RE.exec(out)) !== null) {
      if (m.index < cursor) continue;
      matched = true;
      const start = m.index;
      const headerEnd = start + m[0].length;
      if (start > cursor) parts.push(out.slice(cursor, start));
      while (nextEnd !== null && nextEnd.index < headerEnd) {
        PEM_END_RE.lastIndex = Math.max(PEM_END_RE.lastIndex, headerEnd);
        nextEnd = PEM_END_RE.exec(out);
      }
      if (nextEnd === null) {
        // Short-circuit truncated PEM block in O(1)
        const snippet = out.slice(start, Math.min(out.length, headerEnd + 256));
        state.rawSecrets.add(snippet);
        state.matchedRules.add('PEM_PRIVATE_KEY');
        state.redactionCount += 1;
        parts.push('[REDACTED_PRIVATE_KEY]');
        cursor = out.length;
        break;
      }
      const end = nextEnd.index + nextEnd[0].length;
      state.rawSecrets.add(out.slice(start, end));
      state.matchedRules.add('PEM_PRIVATE_KEY');
      state.redactionCount += 1;
      parts.push('[REDACTED_PRIVATE_KEY]');
      cursor = end;
      PEM_BEGIN_RE.lastIndex = end;
    }

    if (matched) {
      if (cursor < out.length) parts.push(out.slice(cursor));
      out = parts.join('');
    }
  }
  for (const auxRe of [PEM_END_RE, PROC_ENCRYPTED_RE, PUTTY_KEY_RE]) {
    auxRe.lastIndex = 0;
    out = out.replace(auxRe, (hit) => {
      state.rawSecrets.add(hit);
      state.matchedRules.add('PEM_PRIVATE_KEY');
      state.redactionCount += 1;
      return '[REDACTED_PRIVATE_KEY]';
    });
  }
  return out;
}

function redactUrlsLinear(text, state) {
  if (!text.includes('://')) return text;
  const len = text.length;
  let pos = 0;
  const parts = [];
  let lastWritten = 0;

  while (pos < len) {
    const sep = text.indexOf('://', pos);
    if (sep === -1) break;

    let schemeStart = sep;
    while (schemeStart > 0 && sep - schemeStart < 16) {
      const ch = text[schemeStart - 1];
      if (!/[A-Za-z0-9+.-]/.test(ch)) break;
      schemeStart -= 1;
    }
    const scheme = text.slice(schemeStart, sep).toLowerCase();
    const afterScheme = sep + 3;
    if (!URL_SCHEMES.has(scheme)) {
      pos = afterScheme;
      continue;
    }

    let end = afterScheme;
    const maxEnd = Math.min(len, afterScheme + 1024);
    let authorityEnd = -1;
    let atIdx = -1;
    let firstColon = -1;

    while (end < maxEnd && !URL_STOP_CHARS.has(text[end])) {
      const ch = text[end];
      if (authorityEnd === -1) {
        if (ch === '/' || ch === '?' || ch === '#') {
          authorityEnd = end;
        } else if (ch === '@') {
          atIdx = end;
        } else if (ch === ':' && atIdx === -1 && firstColon === -1) {
          firstColon = end;
        }
        if (end - afterScheme > 384) {
          while (end < len && !URL_STOP_CHARS.has(text[end])) end += 1;
          authorityEnd = -2;
          break;
        }
      }
      end += 1;
    }

    pos = end;
    if (authorityEnd === -2) continue;

    const spans = [];
    if (atIdx > afterScheme && firstColon > afterScheme && firstColon < atIdx) {
      const passStart = firstColon + 1;
      const passVal = text.slice(passStart, atIdx);
      if (passVal.length >= 3 && !isTemplateEnvPlaceholder(passVal)) {
        spans.push({ start: passStart, end: atIdx, token: '[REDACTED_CREDENTIAL]', rule: 'URL_CREDENTIAL', raw: passVal });
      }
    }

    const qIdx = text.indexOf('?', afterScheme);
    if (qIdx !== -1 && qIdx < end) {
      const hashIdx = text.indexOf('#', qIdx);
      const qEnd = hashIdx !== -1 && hashIdx < end ? hashIdx : end;
      let cur = qIdx + 1;
      while (cur < qEnd) {
        const amp = text.indexOf('&', cur);
        const segEnd = amp !== -1 && amp < qEnd ? amp : qEnd;
        const eq = text.indexOf('=', cur);
        if (eq > cur && eq < segEnd) {
          const kName = text.slice(cur, eq).trim().toLowerCase();
          const vStart = eq + 1;
          const vVal = text.slice(vStart, segEnd);
          if (SENSITIVE_QUERY_KEYS.has(kName) && vVal.length >= 6 && !isTemplateEnvPlaceholder(vVal)) {
            spans.push({ start: vStart, end: segEnd, token: '[REDACTED_CREDENTIAL]', rule: 'URL_CREDENTIAL', raw: vVal });
          }
        }
        cur = segEnd + 1;
      }
    }

    for (const sp of spans) {
      if (sp.start < lastWritten) continue;
      parts.push(text.slice(lastWritten, sp.start));
      parts.push(sp.token);
      lastWritten = sp.end;
      state.rawSecrets.add(sp.raw);
      state.matchedRules.add(sp.rule);
      state.redactionCount += 1;
    }
  }

  if (lastWritten === 0) return text;
  parts.push(text.slice(lastWritten));
  return parts.join('');
}

function redactAzureSasLinear(text, state) {
  if (!/sig=/i.test(text) || !/sv=/i.test(text)) return text;
  const replacements = [];
  SAS_SEGMENT_RE.lastIndex = 0;
  let seg;
  while ((seg = SAS_SEGMENT_RE.exec(text)) !== null) {
    const s = seg[0];
    if (!SAS_SV_RE.test(s)) continue;
    const sm = SAS_SIG_RE.exec(s);
    if (!sm) continue;
    const val = sm[1];
    if (!val || isTemplateEnvPlaceholder(val)) continue;
    const valStart = seg.index + sm.index + sm[0].length - val.length;
    replacements.push({ start: valStart, end: valStart + val.length, raw: val });
  }
  if (replacements.length === 0) return text;
  const parts = [];
  let cursor = 0;
  for (const r of replacements) {
    if (r.start < cursor) continue;
    parts.push(text.slice(cursor, r.start));
    parts.push('[REDACTED_CREDENTIAL]');
    cursor = r.end;
    state.rawSecrets.add(r.raw);
    state.matchedRules.add('URL_CREDENTIAL');
    state.redactionCount += 1;
  }
  parts.push(text.slice(cursor));
  return parts.join('');
}

function redactCore(inputText, state) {
  let text = redactPemBlocks(inputText, state);
  if (INVISIBLE_UNICODE_RE.test(text)) {
    text = redactInvisibleObfuscatedTokens(text, state);
  }

  const directRules = [
    ['AWS_ACCESS_KEY', AWS_KEY_RE, '[REDACTED_AWS_KEY]', (t) => t.includes('AKIA') || t.includes('ASIA')],
    ['GITHUB_TOKEN', GITHUB_TOK_RE, '[REDACTED_GITHUB_TOKEN]', (t) => t.includes('_')],
    ['ATLASSIAN_TOKEN', ATLASSIAN_TOK_RE, '[REDACTED_ATLASSIAN_TOKEN]', (t) => t.includes('ATATT3x')],
    ['STRIPE_KEY', STRIPE_KEY_RE, '[REDACTED_STRIPE_KEY]', (t) => t.includes('_live_') || t.includes('whsec_')],
    ['SLACK_TOKEN', SLACK_TOK_RE, '[REDACTED_SLACK_TOKEN]', (t) => t.includes('xox')],
    ['JWT_TOKEN', JWT_RE, '[REDACTED_JWT]', (t) => t.includes('eyJ')],
  ];

  for (const [ruleName, re, label, guard] of directRules) {
    if (!guard(text)) continue;
    re.lastIndex = 0;
    text = text.replace(re, (hit) => {
      if (isPlaceholder(hit)) return hit;
      state.rawSecrets.add(hit);
      state.matchedRules.add(ruleName);
      state.redactionCount += 1;
      return label;
    });
  }

  if (/aws_?secret/i.test(text)) {
    AWS_SECRET_ACCESS_KEY_RE.lastIndex = 0;
    text = text.replace(AWS_SECRET_ACCESS_KEY_RE, (full, val) => {
      if (isPlaceholder(val)) return full;
      state.rawSecrets.add(val);
      state.matchedRules.add('CONFIG_SECRET');
      state.redactionCount += 1;
      const idx = full.lastIndexOf(val);
      return idx >= 0 ? `${full.slice(0, idx)}[REDACTED_SECRET]${full.slice(idx + val.length)}` : '[REDACTED_SECRET]';
    });
  }

  if (text.includes('B') || text.includes('b')) {
    BASIC_AUTH_RE.lastIndex = 0;
    text = text.replace(BASIC_AUTH_RE, (full, scheme, rawTok) => {
      const { clean: tok, dots } = stripTrailingDots(rawTok);
      const hasAuthHeader = /^authorization/i.test(scheme);
      if (!isRealBasicCredential(tok, hasAuthHeader)) return full;
      state.rawSecrets.add(tok);
      state.matchedRules.add('BASIC_AUTH');
      state.redactionCount += 1;
      return `${scheme} [REDACTED_BASIC_AUTH]${dots}`;
    });

    BEARER_AUTH_RE.lastIndex = 0;
    text = text.replace(BEARER_AUTH_RE, (full, scheme, rawTok) => {
      const { clean: tok, dots } = stripTrailingDots(rawTok);
      const hasAuthHeader = /^authorization/i.test(scheme);
      if (!isRealBearerCredential(tok, hasAuthHeader)) return full;
      state.rawSecrets.add(tok);
      state.matchedRules.add('BEARER_AUTH');
      state.redactionCount += 1;
      return `${scheme} [REDACTED_BEARER_TOKEN]${dots}`;
    });
  }

  text = redactUrlsLinear(text, state);
  if (text.includes('=')) {
    text = redactAzureSasLinear(text, state);
  }

  // Strictly linear O(n) JSON-quoted, single-quoted, and inline KV secrets
  if ((text.includes('=') || text.includes(':')) && KV_FAST_KEYWORD_RE.test(text)) {
    const len = text.length;
    const parts = [];
    let cursor = 0;
    KV_KEY_HEAD_RE.lastIndex = 0;
    let m;
    while ((m = KV_KEY_HEAD_RE.exec(text)) !== null) {
      if (m.index < cursor) {
        KV_KEY_HEAD_RE.lastIndex = cursor;
        continue;
      }
      const head = m[0];
      const sepIdx = head.search(/[:=]/);
      const rawKey = sepIdx > 0 ? head.slice(0, sepIdx) : head;
      if (!isSecretKvKeyName(rawKey)) {
        continue;
      }
      const valStart = m.index + head.length;
      if (valStart >= len) break;
      const first = text[valStart];
      if (first === '"' || first === "'") {
        const q = first;
        let i = valStart + 1;
        let closed = false;
        while (i < len) {
          const ch = text[i];
          if (ch === '\\') {
            i = Math.min(len, i + 2);
            continue;
          }
          if (ch === q) {
            closed = true;
            break;
          }
          if (ch === '\r' || ch === '\n') break;
          i += 1;
        }
        const rawVal = text.slice(valStart + 1, i);
        if (rawVal.length >= 6 && !isPlaceholder(rawVal) && !/^https?:\/\//i.test(rawVal)) {
          parts.push(text.slice(cursor, valStart + 1));
          parts.push('[REDACTED_SECRET]');
          cursor = i;
          state.rawSecrets.add(rawVal);
          state.matchedRules.add('CONFIG_SECRET');
          state.redactionCount += 1;
        }
        KV_KEY_HEAD_RE.lastIndex = closed ? i + 1 : i;
        continue;
      }
      let end = valStart;
      while (end < len && !KV_UNQUOTED_STOP.has(text[end])) {
        end += 1;
      }
      const rawVal = text.slice(valStart, end);
      if (rawVal.length >= 6 && !isPlaceholder(rawVal) && !/^https?:\/\//i.test(rawVal)) {
        const isColonSep = head.includes(':') && !head.includes('=');
        let skipNaturalProse = false;
        if (isColonSep && !LIVE_VENDOR_PREFIX_RE.test(rawVal)) {
          const strippedVal = stripTrailingDots(rawVal).clean;
          if (
            KV_TICKET_KEY_RE.test(strippedVal) ||
            TECH_PROSE_TOKEN_RE.test(strippedVal) ||
            KV_COLON_PROSE_DESCRIPTORS.has(strippedVal.toLowerCase())
          ) {
            skipNaturalProse = true;
          } else if (/^(?:[a-z]+|[A-Z][a-z]+|[A-Z]+)$/.test(strippedVal)) {
            const after = text.slice(end, end + 12);
            if (/^[ \t]+[A-Za-z0-9(]/.test(after)) skipNaturalProse = true;
          }
        }
        if (!skipNaturalProse) {
          parts.push(text.slice(cursor, valStart));
          parts.push('[REDACTED_SECRET]');
          cursor = end;
          state.rawSecrets.add(rawVal);
          state.matchedRules.add('CONFIG_SECRET');
          state.redactionCount += 1;
        }
      }
      KV_KEY_HEAD_RE.lastIndex = end;
    }
    if (cursor > 0) {
      parts.push(text.slice(cursor));
      text = parts.join('');
    }
  }

  return text;
}

/**
 * Redacts secret material in release notes, commit messages, PR titles/bodies, or paths in linear O(n) time.
 */
export function redactReleaseText(inputText) {
  const original = toSafeString(inputText);
  if (!original) {
    return { redactedText: '', redactionCount: 0, matchedRules: [], rawSecrets: new Set() };
  }
  const state = {
    redactionCount: 0,
    matchedRules: new Set(),
    rawSecrets: new Set(),
  };

  let text = redactCore(original, state);

  const probeNormalized = (candidate) => {
    if (!candidate || candidate === text) return;
    const probeState = { redactionCount: 0, matchedRules: new Set(), rawSecrets: new Set() };
    const probeText = redactCore(candidate, probeState);
    if (probeState.redactionCount > 0) {
      text = probeText;
      state.redactionCount += probeState.redactionCount;
      for (const r of probeState.matchedRules) state.matchedRules.add(r);
      for (const s of probeState.rawSecrets) state.rawSecrets.add(s);
    }
  };

  if (INVISIBLE_UNICODE_RE.test(text)) {
    probeNormalized(stripInvisibleUnicode(text));
  }
  if (text.includes('%')) {
    const decoded = safePercentDecodeBounded(text, 2);
    const cleaned = INVISIBLE_UNICODE_RE.test(decoded) ? stripInvisibleUnicode(decoded) : decoded;
    probeNormalized(cleaned);
    if (cleaned.includes('\\u')) {
      const unesc = safeUnicodeUnescape(cleaned);
      probeNormalized(INVISIBLE_UNICODE_RE.test(unesc) ? stripInvisibleUnicode(unesc) : unesc);
    }
  }
  if (text.includes('\\u')) {
    const unescaped = safeUnicodeUnescape(text);
    const cleaned = INVISIBLE_UNICODE_RE.test(unescaped) ? stripInvisibleUnicode(unescaped) : unescaped;
    probeNormalized(cleaned);
    if (cleaned.includes('%')) {
      const decoded = safePercentDecodeBounded(cleaned, 2);
      probeNormalized(INVISIBLE_UNICODE_RE.test(decoded) ? stripInvisibleUnicode(decoded) : decoded);
    }
  }

  return {
    redactedText: text,
    redactionCount: state.redactionCount,
    matchedRules: [...state.matchedRules].sort(),
    rawSecrets: state.rawSecrets,
  };
}
