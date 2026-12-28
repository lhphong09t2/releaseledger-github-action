import test from 'node:test';
import assert from 'node:assert/strict';

import { redactReleaseText, safeJsonParse } from '../lib/secret_redactor.mjs';
import { buildReleaseAttestation, formatSarif } from '../lib/attestation_engine.mjs';

function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PEM_HDR_RSA = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_RSA = ['-----', 'END ', 'RSA PRIVATE ', 'KEY-----'].join('');
const PEM_END_CERT = ['-----', 'END ', 'CERTIFICATE-----'].join('');
const FAKE_GH = ['gh', 'p_', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ012345'].join('');
const FAKE_AWS = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
const NOISE = ['', '\x00', '\x07', '\x1B', '\x7F', '\u0085', '\u009B', '\uD800', '\uDC00'];

test('fuzz: redactReleaseText resists spoofed END markers, multi-block PEM, and 100 KB unclosed PEM', () => {
  const rng = makeRng(0x2e1e0101);
  const t0 = performance.now();

  const spoofed = `${PEM_HDR_RSA}\nMIIEpAIBAAKCAQEASECRET1\n${PEM_END_CERT}\nMIIEpAIBAAKCAQEA_LEAKED_KEY_BODY\n${PEM_END_RSA}`;
  const res = redactReleaseText(spoofed);
  assert.equal(res.redactedText.includes('LEAKED_KEY_BODY'), false);
  assert.equal(res.redactedText.includes('SECRET1'), false);
  assert.ok(res.redactionCount >= 1);

  const pBeg = ['-----', 'BEGIN ', 'PRIVATE ', 'KEY-----'].join('');
  const pEnd = ['-----', 'END ', 'PRIVATE ', 'KEY-----'].join('');
  const adj = `${pBeg}\nFIRST_KEY_SECRET\n${pEnd} ${pBeg}\nSECOND_KEY_LEAK\n${pEnd}`;
  const adjRes = redactReleaseText(adj);
  assert.equal(adjRes.redactedText.includes('FIRST_KEY_SECRET'), false);
  assert.equal(adjRes.redactedText.includes('SECOND_KEY_LEAK'), false);
  assert.equal(adjRes.redactionCount, 2);

  const unclosed100k = `${PEM_HDR_RSA} `.repeat(4000);
  const t1 = performance.now();
  const r100k = redactReleaseText(unclosed100k);
  assert.ok(performance.now() - t1 < 50);
  assert.ok(r100k.redactedText.includes('[REDACTED_PRIVATE_KEY]'));

  for (let i = 0; i < 500; i += 1) {
    const n = NOISE[Math.floor(rng() * NOISE.length)];
    const r = redactReleaseText(`${n}commit ${i} ${FAKE_GH} ${FAKE_AWS}`);
    assert.equal(r.redactedText.includes(FAKE_GH), false);
    assert.equal(r.redactedText.includes(FAKE_AWS), false);
  }
  assert.ok(performance.now() - t0 < 250);
});

test('fuzz: attestation engine SARIF redaction and prototype-pollution-safe JSON parsing', () => {
  const t0 = performance.now();
  const att = buildReleaseAttestation({
    releaseVersion: 'v1.2.3',
    commitSha: 'a1b2c3d4e5f6',
    environment: 'production',
    repository: 'org/repo',
    timestampUtc: '2026-12-27T00:00:00Z',
    releaseNotes: `Deploy RL-101 ${FAKE_GH} ${PEM_HDR_RSA}\nSECRET\n${PEM_END_CERT}\nLEAKEDTAIL\n${PEM_END_RSA}`,
    artifacts: [],
  });
  const sarifRaw = formatSarif(att, '1.0.1');
  assert.equal(JSON.parse(sarifRaw).version, '2.1.0');
  assert.equal(sarifRaw.includes(FAKE_GH), false);
  assert.equal(sarifRaw.includes('LEAKEDTAIL'), false);

  const parsed = safeJsonParse('{"v":1,"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}');
  assert.equal(parsed.v, 1);
  assert.equal(({}).polluted, undefined);
  assert.ok(performance.now() - t0 < 250);
});
