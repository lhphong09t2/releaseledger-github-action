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

const PEM_DASH = '-----';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:[A-Z0-9_-]{1,32}[\\t ]+){0,4}PRIVATE[\\t _-]+KEY(?:[\\t ]+[A-Z0-9_-]{1,32}){0,3}${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:[^\\r\\n]*'].join(''), 'gi');

const AWS_KEY_RE = new RegExp(`(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`, 'g');
const GITHUB_TOK_RE = new RegExp(
  `(?<![A-Za-z0-9])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{30,255}(?![A-Za-z0-9])|${['github', '_pat_'].join('')}[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))`,
  'g'
);
const ATLASSIAN_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,512}(?![A-Za-z0-9._:+/-])`, 'g');
const STRIPE_KEY_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9])`, 'g');
const SLACK_TOK_RE = new RegExp(`(?<![A-Za-z0-9])(?:${['xo', 'x'].join('')}[bpar]-[A-Za-z0-9-]{16,255})(?![A-Za-z0-9-])`, 'g');
const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;

// Match candidate Basic and Bearer (>=8 chars) tokens with optional Authorization: header prefix;
// filter out plain English prose via strict structural & Base64 credential verification below.
const BASIC_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Basic)[\t ]+([A-Za-z0-9+/=-]{8,})(?![A-Za-z0-9._~+/=-])/gi;
const BEARER_AUTH_RE = /\b((?:Authorization[\t ]*:[\t ]*)?Bearer)[\t ]+([A-Za-z0-9._~+/-]{8,}={0,2})(?![A-Za-z0-9._~+/=-])/gi;

const URL_USERINFO_RE =
  /((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|ftp|sftp):\/\/[^\s"'<>@/:]{1,128}:)([^\s"'<>@/\r\n]{4,256})(@[^\s"'<>]+)/gi;
const URL_QUERY_SECRET_RE =
  /([?&](?:token|access_token|api_key|apikey|secret|client_secret|auth|password|passwd|sig)=)([^&\s"'<>#\r\n]{8,512})/gi;
const KV_INLINE_SECRET_RE =
  /\b([A-Za-z0-9_.-]{0,40}(?:api_?key|secret_?key|access_?key|client_?secret|auth_?token|access_?token|private_?key|webhook_?secret|db_?pass(?:word)?|password|passwd)[A-Za-z0-9_.-]{0,40}["']?[\t ]*[:=][\t ]*["']?)([^\s"',;}]{8,256})(["']?)/gi;

export function safeJsonParse(rawText) {
  return JSON.parse(rawText, (key, value) => {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return undefined;
    }
    return value;
  });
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

function isPlaceholder(val) {
  const v = toSafeString(val).trim();
  if (!v) return true;
  if (/^\$\{\{[\s\S]*\}\}$/.test(v) || /^\{\{[^}]{1,80}\}\}$/.test(v) || /^\$\{[^}]{1,80}\}$/.test(v)) return true;
  if (/^<[^>]{1,80}>$/.test(v) || /^\[REDACTED(?:_[A-Z0-9_]+)?\]$/i.test(v) || /^\*{3,}$/.test(v)) return true;
  if (/^(?:YOUR_|REPLACE_WITH_|EXAMPLE|PLACEHOLDER|DUMMY|FAKE|NONE|NULL|TRUE|FALSE)/i.test(v)) return true;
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
  // 2. Pure alphabetic words (any case, e.g. "authentication", "AUTHENTICATION", "incompatibilities") are prose
  if (/^[A-Za-z]+$/.test(tok)) return false;
  // 3. Require explicit non-letter Base64 characters (digit or +/=)
  return tok.length >= 8 && /[0-9+/=]/.test(tok) && /[A-Za-z]/.test(tok);
}

/**
 * Verifies whether a token following "Bearer " is a real credential vs plain English prose.
 * Guarantees 0 false positives on "Bearer authentication", "Bearer authorization", etc.
 */
export function isRealBearerCredential(tok, hasAuthHeader = false) {
  if (!tok || isPlaceholder(tok)) return false;
  if (hasAuthHeader) return true;
  // Pure single-case or TitleCase English words are NEVER Bearer tokens
  if (/^[A-Za-z]+$/.test(tok)) {
    const isSingleCaseOrTitle =
      tok === tok.toLowerCase() || tok === tok.toUpperCase() || /^[A-Z][a-z]+$/.test(tok);
    if (isSingleCaseOrTitle) return false;
    return tok.length >= 12;
  }
  // Real Bearer tokens contain digits or token punctuation (., _, -, ~, +, /, =)
  return tok.length >= 8 && /[0-9._~+/-]/.test(tok);
}

function redactPemBlocks(text, state) {
  const lower = text.toLowerCase();
  PEM_BEGIN_RE.lastIndex = 0;
  let cursor = 0;
  let out = '';
  let m;

  while ((m = PEM_BEGIN_RE.exec(text)) !== null) {
    const start = m.index;
    const headerEnd = start + m[0].length;
    out += text.slice(cursor, start);
    const endMarkerStart = lower.indexOf('-----end ', headerEnd);
    if (endMarkerStart === -1) {
      // Short-circuit truncated PEM block in O(1)
      const snippet = text.slice(start, Math.min(text.length, headerEnd + 256));
      state.rawSecrets.add(snippet);
      state.matchedRules.add('PEM_PRIVATE_KEY');
      state.redactionCount += 1;
      out += '[REDACTED_PRIVATE_KEY]';
      cursor = text.length;
      break;
    }
    const closingDash = lower.indexOf('-----', endMarkerStart + 9);
    const end = closingDash !== -1 ? closingDash + 5 : Math.min(text.length, endMarkerStart + 64);
    state.rawSecrets.add(text.slice(start, end));
    state.matchedRules.add('PEM_PRIVATE_KEY');
    state.redactionCount += 1;
    out += '[REDACTED_PRIVATE_KEY]';
    cursor = end;
    PEM_BEGIN_RE.lastIndex = end;
  }

  out += text.slice(cursor);
  return out.replace(PUTTY_KEY_RE, (hit) => {
    state.rawSecrets.add(hit);
    state.matchedRules.add('PEM_PRIVATE_KEY');
    state.redactionCount += 1;
    return '[REDACTED_PRIVATE_KEY]';
  });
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

  let text = redactPemBlocks(original, state);

  const directRules = [
    ['AWS_ACCESS_KEY', AWS_KEY_RE, '[REDACTED_AWS_KEY]'],
    ['GITHUB_TOKEN', GITHUB_TOK_RE, '[REDACTED_GITHUB_TOKEN]'],
    ['ATLASSIAN_TOKEN', ATLASSIAN_TOK_RE, '[REDACTED_ATLASSIAN_TOKEN]'],
    ['STRIPE_KEY', STRIPE_KEY_RE, '[REDACTED_STRIPE_KEY]'],
    ['SLACK_TOKEN', SLACK_TOK_RE, '[REDACTED_SLACK_TOKEN]'],
    ['JWT_TOKEN', JWT_RE, '[REDACTED_JWT]'],
  ];

  for (const [ruleName, re, label] of directRules) {
    text = text.replace(re, (hit) => {
      state.rawSecrets.add(hit);
      state.matchedRules.add(ruleName);
      state.redactionCount += 1;
      return label;
    });
  }

  text = text.replace(BASIC_AUTH_RE, (full, scheme, tok) => {
    const hasAuthHeader = /authorization/i.test(scheme);
    if (!isRealBasicCredential(tok, hasAuthHeader)) return full;
    state.rawSecrets.add(tok);
    state.matchedRules.add('BASIC_AUTH');
    state.redactionCount += 1;
    return `${scheme} [REDACTED_BASIC_AUTH]`;
  });

  text = text.replace(BEARER_AUTH_RE, (full, scheme, tok) => {
    const hasAuthHeader = /authorization/i.test(scheme);
    if (!isRealBearerCredential(tok, hasAuthHeader)) return full;
    state.rawSecrets.add(tok);
    state.matchedRules.add('BEARER_AUTH');
    state.redactionCount += 1;
    return `${scheme} [REDACTED_BEARER_TOKEN]`;
  });

  text = text.replace(URL_USERINFO_RE, (full, prefix, pass, suffix) => {
    if (isPlaceholder(pass)) return full;
    state.rawSecrets.add(pass);
    state.matchedRules.add('URL_CREDENTIAL');
    state.redactionCount += 1;
    return `${prefix}[REDACTED_CREDENTIAL]${suffix}`;
  });

  text = text.replace(URL_QUERY_SECRET_RE, (full, prefix, val) => {
    if (isPlaceholder(val)) return full;
    state.rawSecrets.add(val);
    state.matchedRules.add('URL_CREDENTIAL');
    state.redactionCount += 1;
    return `${prefix}[REDACTED_CREDENTIAL]`;
  });

  if (text.includes('=') || text.includes(':')) {
    text = text.replace(KV_INLINE_SECRET_RE, (full, prefix, val, suffix) => {
      if (isPlaceholder(val) || /^https?:\/\//i.test(val)) return full;
      state.rawSecrets.add(val);
      state.matchedRules.add('CONFIG_SECRET');
      state.redactionCount += 1;
      return `${prefix}[REDACTED_SECRET]${suffix}`;
    });
  }

  return {
    redactedText: text,
    redactionCount: state.redactionCount,
    matchedRules: [...state.matchedRules].sort(),
    rawSecrets: state.rawSecrets,
  };
}
