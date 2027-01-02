/**
 * Streaming Bounded SHA-256 Artifact Hasher for RevClamp ReleaseLedger CI Gate.
 *
 * Security & Memory-Safety Invariants:
 * - Streaming fs.createReadStream + crypto.createHash('sha256') (never buffers large artifacts in RAM).
 * - Opens every artifact with O_RDONLY | O_NOFOLLOW + fstatSync regular-file & byte-limit check.
 * - Enforces strict per-file streaming byte ceiling (maxArtifactBytes, default 256 MiB fail-closed).
 * - Enforces fs.realpathSync root containment + per-segment lstatSync symlink safety + loop guard.
 * - Sorts all artifacts strictly by normalized POSIX relative path for byte-identical determinism.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hasPathTraversalSegment, isBinaryOrNonUtf8Buffer, stripInvisibleUnicode } from './secret_redactor.mjs';

export const DEFAULT_MAX_ARTIFACT_BYTES = 256 * 1024 * 1024;
export const HARD_MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024;
export const HARD_MAX_FILES = 5000;
export const MAX_DIR_DEPTH = 32;

const IGNORED_DIRS = new Set(['.git', 'node_modules', '.hg', '.svn']);
const cmpCodeUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function normalizePosix(relPath) {
  return relPath.split(path.sep).join('/');
}

export function matchSimpleGlob(pattern, candidate) {
  const pat = String(pattern || '').trim();
  if (!pat || pat === '*' || pat === '**/*') return true;
  for (const p of pat.split(',').map((s) => s.trim()).filter(Boolean)) {
    if (matchOneGlob(p, candidate)) return true;
  }
  return false;
}

function matchSegmentGlob(pattern, text) {
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const p = pattern.replace(/\*+/g, '*');

  while (ti < text.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === text[ti])) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi += 1;
  return pi === p.length;
}

function matchOneGlob(pattern, text) {
  const cleanPat = pattern.replace(/^\.\//, '');
  if (!cleanPat.includes('/')) {
    return matchSegmentGlob(cleanPat, path.posix.basename(text));
  }
  const rawSegs = cleanPat.split('/').filter((s) => s.length > 0 && s !== '.');
  const pSegs = [];
  for (const seg of rawSegs) {
    if (seg === '**' && pSegs[pSegs.length - 1] === '**') continue;
    pSegs.push(seg);
  }
  const tSegs = text.replace(/^\.\//, '').split('/').filter((s) => s.length > 0);
  let pi = 0;
  let ti = 0;
  let starSegIdx = -1;
  let matchSegIdx = 0;
  while (ti < tSegs.length) {
    if (pi < pSegs.length && pSegs[pi] === '**') {
      starSegIdx = pi;
      matchSegIdx = ti;
      pi += 1;
    } else if (pi < pSegs.length && matchSegmentGlob(pSegs[pi], tSegs[ti])) {
      pi += 1;
      ti += 1;
    } else if (starSegIdx !== -1) {
      pi = starSegIdx + 1;
      matchSegIdx += 1;
      ti = matchSegIdx;
    } else {
      return false;
    }
  }
  while (pi < pSegs.length && pSegs[pi] === '**') pi += 1;
  return pi === pSegs.length;
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

/**
 * Hashes a single artifact file via O_NOFOLLOW open + fstatSync + streaming SHA-256.
 */
function readFdBounded(fd, limit) {
  const chunks = [];
  const chunkSize = Math.min(65536, limit + 1);
  let total = 0;
  while (total <= limit) {
    const want = Math.min(chunkSize, limit + 1 - total);
    const buf = Buffer.allocUnsafe(want);
    const n = fs.readSync(fd, buf, 0, want, null);
    if (n <= 0) break;
    chunks.push(buf.subarray(0, n));
    total += n;
  }
  if (total > limit) {
    const err = new Error('File exceeds maximum safe scan size.');
    err.code = 'EFBIG';
    throw err;
  }
  const merged = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, total);
  return new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength);
}

export function readBoundedUtf8FileSync(absPath, maxBytes = 5 * 1024 * 1024) {
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : 5 * 1024 * 1024;
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (err) {
    return { ok: false, error: err?.code === 'ELOOP' ? 'Refused symbolic link file.' : `Cannot inspect file: ${err?.code || 'read error'}` };
  }
  if (lst.isSymbolicLink()) {
    return { ok: false, error: 'Refused symbolic link file.' };
  }
  if (!lst.isFile()) {
    return { ok: false, error: 'Refused non-regular file.' };
  }
  if (typeof lst.size !== 'number' || !Number.isFinite(lst.size) || lst.size < 0) {
    return { ok: false, error: 'Refused file with invalid size metadata.' };
  }
  if (lst.size === 0 || lst.size > limit) {
    return { ok: false, error: `File must be non-empty and <= ${limit} bytes.` };
  }
  const hasNoFollow = typeof fs.constants?.O_NOFOLLOW === 'number' && fs.constants.O_NOFOLLOW !== 0;
  const flags =
    (fs.constants.O_RDONLY || 0) |
    (hasNoFollow ? fs.constants.O_NOFOLLOW : 0) |
    (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
  let fd = -1;
  try {
    fd = fs.openSync(absPath, flags);
    const st = fs.fstatSync(fd);
    if (typeof st.isSymbolicLink === 'function' && st.isSymbolicLink()) {
      return { ok: false, error: 'Refused symbolic link file.' };
    }
    if (!st.isFile()) {
      return { ok: false, error: 'Refused non-regular file.' };
    }
    if (typeof st.size !== 'number' || !Number.isFinite(st.size) || st.size < 0) {
      return { ok: false, error: 'Refused file with invalid size metadata.' };
    }
    if (st.size === 0 || st.size > limit) {
      return { ok: false, error: `File must be non-empty and <= ${limit} bytes.` };
    }
    const rawBytes = readFdBounded(fd, limit);
    if (isBinaryOrNonUtf8Buffer(rawBytes)) {
      return { ok: false, error: 'Refused binary or non-UTF-8 file.' };
    }
    return { ok: true, text: new TextDecoder('utf-8', { fatal: true }).decode(rawBytes) };
  } catch (err) {
    if (err?.code === 'ELOOP') return { ok: false, error: 'Refused symbolic link file.' };
    if (err?.code === 'EFBIG') return { ok: false, error: `File must be non-empty and <= ${limit} bytes.` };
    return { ok: false, error: `Cannot read file: ${err?.code || 'read error'}` };
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

export async function streamHashSingleFile(absPath, relPath, maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES) {
  if (!Number.isFinite(maxArtifactBytes) || maxArtifactBytes <= 0) {
    return { ok: false, exitCode: 2, error: 'Invalid max-artifact-bytes limit.' };
  }
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (err) {
    return {
      ok: false,
      exitCode: 2,
      error: err?.code === 'ELOOP' ? `Refused symbolic link artifact "${relPath}".` : `Cannot inspect artifact "${relPath}": ${err?.code || 'stat error'}`,
    };
  }
  if (lst.isSymbolicLink()) {
    return { ok: false, exitCode: 2, error: `Refused symbolic link artifact "${relPath}".` };
  }
  if (!lst.isFile()) {
    return { ok: false, exitCode: 2, error: `Artifact "${relPath}" is not a regular file.` };
  }
  if (typeof lst.size !== 'number' || !Number.isFinite(lst.size) || lst.size < 0) {
    return { ok: false, exitCode: 2, error: `Artifact "${relPath}" has invalid size metadata.` };
  }
  const hasNoFollow = typeof fs.constants?.O_NOFOLLOW === 'number' && fs.constants.O_NOFOLLOW !== 0;
  const flags =
    (fs.constants.O_RDONLY || 0) |
    (hasNoFollow ? fs.constants.O_NOFOLLOW : 0) |
    (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
  let fd;
  try {
    fd = fs.openSync(absPath, flags);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      return { ok: false, exitCode: 2, error: `Refused symbolic link artifact "${relPath}" (O_NOFOLLOW).` };
    }
    return { ok: false, exitCode: 2, error: `Cannot open artifact "${relPath}": ${err?.code || 'open error'}` };
  }

  let st;
  try {
    st = fs.fstatSync(fd);
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
    return { ok: false, exitCode: 2, error: `Cannot stat artifact "${relPath}": ${err?.code || 'stat error'}` };
  }

  if (typeof st.isSymbolicLink === 'function' && st.isSymbolicLink()) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    return { ok: false, exitCode: 2, error: `Refused symbolic link artifact "${relPath}".` };
  }

  if (!st.isFile() || typeof st.size !== 'number' || !Number.isFinite(st.size) || st.size < 0) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    return { ok: false, exitCode: 2, error: `Artifact "${relPath}" is not a regular file.` };
  }

  if (st.size > maxArtifactBytes) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    return {
      ok: false,
      exitCode: 2,
      error: `Artifact "${relPath}" (${st.size} bytes) exceeds max-artifact-bytes limit (${maxArtifactBytes} bytes).`,
    };
  }

  return new Promise((resolve) => {
    const hash = crypto.createHash('sha256');
    let bytesRead = 0;
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const stream = fs.createReadStream(null, { fd, autoClose: true, highWaterMark: 65536 });
    stream.on('data', (chunk) => {
      bytesRead += chunk.length;
      if (bytesRead > maxArtifactBytes) {
        stream.destroy();
        finish({
          ok: false,
          exitCode: 2,
          error: `Artifact "${relPath}" exceeded max-artifact-bytes limit (${maxArtifactBytes} bytes) during streaming.`,
        });
        return;
      }
      hash.update(chunk);
    });
    stream.on('error', (err) => {
      finish({
        ok: false,
        exitCode: 2,
        error: `Failed streaming artifact "${relPath}": ${err?.code || 'stream error'}`,
      });
    });
    stream.on('end', () => {
      finish({
        ok: true,
        artifact: {
          path: relPath,
          sha256: hash.digest('hex'),
          sizeBytes: bytesRead,
        },
      });
    });
  });
}

/**
 * Discovers and stream-hashes all release artifacts beneath a directory or single file.
 * Rejects/skips escaping symlinks and sorts output deterministically by POSIX path.
 */
export async function hashReleaseArtifacts(targetRealPath, options = {}) {
  const rawMaxFiles = options.maxFiles === undefined || options.maxFiles === null ? 25 : Number(options.maxFiles);
  if (!Number.isFinite(rawMaxFiles) || rawMaxFiles < 1) {
    return { ok: false, exitCode: 2, error: 'Invalid max-files limit.' };
  }
  const maxFiles = Math.min(Math.floor(rawMaxFiles), HARD_MAX_FILES);

  const rawMaxArtifactBytes =
    options.maxArtifactBytes === undefined || options.maxArtifactBytes === null
      ? DEFAULT_MAX_ARTIFACT_BYTES
      : Number(options.maxArtifactBytes);
  if (!Number.isFinite(rawMaxArtifactBytes) || rawMaxArtifactBytes <= 0) {
    return { ok: false, exitCode: 2, error: 'Invalid max-artifact-bytes limit.' };
  }
  const maxArtifactBytes = Math.min(Math.max(Math.floor(rawMaxArtifactBytes), 1024), HARD_MAX_ARTIFACT_BYTES);
  const glob = options.glob || '';
  const notices = [];
  const skippedEntries = [];

  let rootStat;
  try {
    rootStat = fs.statSync(targetRealPath);
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Cannot access artifacts-path: ${err?.code || 'stat error'}` };
  }

  if (rootStat.isFile()) {
    const rel = options.singleRelPath || path.basename(targetRealPath);
    if (glob && !matchSimpleGlob(glob, rel) && !matchSimpleGlob(glob, path.posix.basename(rel))) {
      return {
        ok: true,
        scannedFiles: 0,
        truncated: false,
        truncatedByFiles: false,
        truncatedByDepth: false,
        artifacts: [],
        skippedEntries: [],
        notices: [`Skipped single artifact "${rel}" (excluded by glob filter).`],
      };
    }
    const res = await streamHashSingleFile(targetRealPath, rel, maxArtifactBytes);
    if (!res.ok) return res;
    return {
      ok: true,
      scannedFiles: 1,
      truncated: false,
      truncatedByFiles: false,
      truncatedByDepth: false,
      artifacts: [res.artifact],
      skippedEntries: [],
      notices,
    };
  }

  if (!rootStat.isDirectory()) {
    return { ok: false, exitCode: 2, error: 'artifacts-path must be a regular file or directory.' };
  }

  const realRoot = fs.realpathSync(targetRealPath);
  const candidates = [];
  const visitedDirs = new Set();
  let truncated = false;
  let truncatedByFiles = false;
  let truncatedByDepth = false;
  let truncatedByErrors = false;

  function walk(absDir, depth) {
    if (truncatedByFiles) return;
    if (depth > MAX_DIR_DEPTH) {
      truncated = true;
      if (!truncatedByDepth) {
        truncatedByDepth = true;
        notices.push(`Stopped artifact discovery after maximum directory depth (${MAX_DIR_DEPTH}).`);
      }
      return;
    }
    let realDir;
    try {
      realDir = fs.realpathSync(absDir);
    } catch {
      truncated = true;
      truncatedByErrors = true;
      const relErr = normalizePosix(path.relative(realRoot, absDir));
      notices.push(`Skipped unreadable directory: "${relErr || '.'}".`);
      return;
    }
    if (!isWithinRealDir(realRoot, realDir)) {
      const relEsc = normalizePosix(path.relative(realRoot, absDir));
      notices.push(`Skipped symlink directory escaping artifacts-path root: "${relEsc}".`);
      skippedEntries.push(`escaping-dir:${relEsc}`);
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      truncated = true;
      truncatedByErrors = true;
      const relErr = normalizePosix(path.relative(realRoot, absDir));
      notices.push(`Skipped unreadable directory "${relErr || '.'}": ${err?.code || 'read error'}.`);
      return;
    }
    entries.sort((a, b) => cmpCodeUnits(a.name, b.name));

    for (const ent of entries) {
      if (truncatedByFiles) return;
      const full = path.join(absDir, ent.name);
      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch (err) {
        truncated = true;
        truncatedByErrors = true;
        const relErr = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped unreadable entry "${relErr || '.'}": ${err?.code || 'lstat error'}.`);
        continue;
      }
      if (lst.isSymbolicLink()) {
        const relEsc = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped symbolic link inside artifacts-path: "${relEsc}".`);
        skippedEntries.push(`symlink:${relEsc}`);
        continue;
      }
      if (lst.isDirectory()) {
        if (IGNORED_DIRS.has(stripInvisibleUnicode(ent.name))) continue;
        walk(full, depth + 1);
      } else if (lst.isFile()) {
        const rel = normalizePosix(path.relative(realRoot, full));
        if (hasPathTraversalSegment(rel)) {
          notices.push('Skipped artifact with disallowed path traversal segment.');
          skippedEntries.push('traversal-entry');
          continue;
        }
        if (glob && !matchSimpleGlob(glob, rel)) continue;
        if (candidates.length >= maxFiles) {
          truncated = true;
          truncatedByFiles = true;
          return;
        }
        candidates.push({ absPath: full, relPath: rel });
      } else {
        const relOther = normalizePosix(path.relative(realRoot, full));
        const kind = lst.isFIFO()
          ? 'fifo'
          : lst.isSocket()
            ? 'socket'
            : lst.isCharacterDevice() || lst.isBlockDevice()
              ? 'device'
              : 'non-regular';
        notices.push(`Skipped non-regular ${kind} entry inside artifacts-path: "${relOther}".`);
        skippedEntries.push(`${kind}:${relOther}`);
      }
    }
  }

  walk(realRoot, 0);
  candidates.sort((a, b) => cmpCodeUnits(a.relPath, b.relPath));

  const artifacts = [];
  for (const c of candidates) {
    const res = await streamHashSingleFile(c.absPath, c.relPath, maxArtifactBytes);
    if (!res.ok) return res;
    artifacts.push(res.artifact);
  }

  artifacts.sort((a, b) => cmpCodeUnits(a.path, b.path));
  skippedEntries.sort(cmpCodeUnits);
  return {
    ok: true,
    scannedFiles: candidates.length,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    truncatedByErrors,
    artifacts,
    skippedEntries,
    notices,
  };
}
