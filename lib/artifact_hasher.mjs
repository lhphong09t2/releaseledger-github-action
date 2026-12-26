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

function matchOneGlob(pattern, text) {
  const target = pattern.includes('/') ? text : path.posix.basename(text);
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const p = pattern.replace(/\*+/g, '*');

  while (ti < target.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === target[ti])) {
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

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

/**
 * Hashes a single artifact file via O_NOFOLLOW open + fstatSync + streaming SHA-256.
 */
export async function streamHashSingleFile(absPath, relPath, maxArtifactBytes = DEFAULT_MAX_ARTIFACT_BYTES) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(absPath, flags);
  } catch (err) {
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      return { ok: false, exitCode: 2, error: `Refused symbolic link artifact "${relPath}" (O_NOFOLLOW).` };
    }
    return { ok: false, exitCode: 2, error: `Cannot open artifact "${relPath}": ${err?.code || err?.message}` };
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
    return { ok: false, exitCode: 2, error: `Cannot stat artifact "${relPath}": ${err?.code || err?.message}` };
  }

  if (!st.isFile()) {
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
        error: `Failed streaming artifact "${relPath}": ${err?.code || err?.message}`,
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
  const maxFiles = Math.min(Math.max(Number(options.maxFiles ?? 25), 1), HARD_MAX_FILES);
  const maxArtifactBytes = Math.min(
    Math.max(Number(options.maxArtifactBytes ?? DEFAULT_MAX_ARTIFACT_BYTES), 1024),
    HARD_MAX_ARTIFACT_BYTES
  );
  const glob = options.glob || '';
  const notices = [];

  let rootStat;
  try {
    rootStat = fs.statSync(targetRealPath);
  } catch (err) {
    return { ok: false, exitCode: 2, error: `Cannot access artifacts-path: ${err?.code || err?.message}` };
  }

  if (rootStat.isFile()) {
    const rel = options.singleRelPath || path.basename(targetRealPath);
    const res = await streamHashSingleFile(targetRealPath, rel, maxArtifactBytes);
    if (!res.ok) return res;
    return {
      ok: true,
      scannedFiles: 1,
      truncated: false,
      artifacts: [res.artifact],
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

  function walk(absDir, depth) {
    if (depth > MAX_DIR_DEPTH || truncated) return;
    let realDir;
    try {
      realDir = fs.realpathSync(absDir);
    } catch {
      return;
    }
    if (!isWithinRealDir(realRoot, realDir)) {
      notices.push(`Skipped symlink directory escaping artifacts-path root: "${normalizePosix(path.relative(realRoot, absDir))}".`);
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => cmpCodeUnits(a.name, b.name));

    for (const ent of entries) {
      if (truncated) return;
      const full = path.join(absDir, ent.name);
      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink()) {
        const relEsc = normalizePosix(path.relative(realRoot, full));
        notices.push(`Skipped symbolic link inside artifacts-path: "${relEsc}".`);
        continue;
      }
      if (lst.isDirectory()) {
        if (IGNORED_DIRS.has(ent.name)) continue;
        walk(full, depth + 1);
      } else if (lst.isFile()) {
        const rel = normalizePosix(path.relative(realRoot, full));
        if (glob && !matchSimpleGlob(glob, rel)) continue;
        if (candidates.length >= maxFiles) {
          truncated = true;
          return;
        }
        candidates.push({ absPath: full, relPath: rel });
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
  return {
    ok: true,
    scannedFiles: candidates.length,
    truncated,
    artifacts,
    notices,
  };
}
