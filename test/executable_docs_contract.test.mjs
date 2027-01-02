import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { ACTION_VERSION } from '../lib/action_runner.mjs';
import { formatSarif } from '../lib/attestation_engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function readRel(relPath) {
  return fs.readFileSync(path.join(rootDir, relPath), 'utf8');
}

function collectJsFiles(relDirs) {
  const out = [];
  for (const rel of relDirs) {
    const dir = path.join(rootDir, rel);
    if (!fs.existsSync(dir)) continue;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && /\.(?:mjs|js|cjs)$/.test(entry.name)) out.push(full);
    }
  }
  return out;
}

function parseActionYml(yml) {
  const inputsSec = yml.match(/^inputs:\n([\s\S]*?)^outputs:/m)?.[1] || '';
  const outputsSec = yml.match(/^outputs:\n([\s\S]*?)^runs:/m)?.[1] || '';
  const mainEntry = yml.match(/^\s*main:\s*['"]?([^'"\n]+)['"]?/m)?.[1]?.trim() || '';
  const inputs = [];
  const defaults = {};
  const inputChunks = inputsSec.split(/\n(?=  [a-z0-9-]+:)/);
  for (const ch of inputChunks) {
    const name = ch.match(/^\s*([a-z0-9-]+):/)?.[1];
    if (!name) continue;
    inputs.push(name);
    const defMatch = ch.match(/^\s*default:\s*'([^']*)'/m);
    if (defMatch) defaults[name] = defMatch[1];
  }
  const outputs = [...outputsSec.matchAll(/^  ([a-z0-9-]+):/gm)].map((m) => m[1]);
  const exitDesc = outputsSec.match(/  exit-code:\n([\s\S]*?)(?=\n  [a-z0-9-]+:|$)/)?.[1] || '';
  return { inputs, defaults, outputs, exitDesc, mainEntry };
}

test('executable docs contract: action.yml inputs, defaults, outputs, and entrypoint match runtime and README 1:1', () => {
  const pkg = JSON.parse(readRel('package.json'));
  assert.match(pkg.scripts.test, /test\/\*\.test\.mjs/, 'npm test must include test/*.test.mjs');

  const yml = parseActionYml(readRel('action.yml'));
  assert.ok(yml.mainEntry && fs.existsSync(path.join(rootDir, yml.mainEntry)), `Missing runs.main: ${yml.mainEntry}`);
  assert.equal(yml.defaults['post-pr-comment'], 'false', 'post-pr-comment must default to false (zero egress)');
  assert.equal(yml.defaults['fetch-pr-metadata'], 'false', 'fetch-pr-metadata must default to false (zero egress)');

  const runtimeSrc = collectJsFiles(['lib', 'src']).map((f) => fs.readFileSync(f, 'utf8')).join('\n');
  for (const input of yml.inputs) {
    const envName = `INPUT_${input.toUpperCase().replace(/-/g, '_')}`;
    assert.ok(runtimeSrc.includes(input) || runtimeSrc.includes(envName), `Unused action.yml input: ${input}`);
  }
  for (const output of yml.outputs) {
    assert.ok(runtimeSrc.includes(output), `Unused action.yml output: ${output}`);
  }

  const readme = readRel('README.md');
  const withBlocks = [...readme.matchAll(/with:\n((?:[ \t]+[a-z0-9-]+:.*\n)+)/g)];
  for (const b of withBlocks) {
    for (const km of b[1].matchAll(/^[ \t]+([a-z0-9-]+):/gm)) {
      assert.ok(yml.inputs.includes(km[1]), `README.md with: references unknown input "${km[1]}"`);
    }
  }
  for (const m of readme.matchAll(/outputs\.([a-z0-9-]+)/g)) {
    assert.ok(yml.outputs.includes(m[1]), `README.md references unknown output "${m[1]}"`);
  }

  const docInputs = new Set();
  const docOutputs = new Set();
  let section = '';
  for (const line of readme.split('\n')) {
    if (/^##\s+Inputs\b/.test(line)) section = 'inputs';
    else if (/^##\s+Outputs\b/.test(line)) section = 'outputs';
    else if (/^##\s+/.test(line)) section = '';

    const tm = line.match(/^\|\s*`([a-z0-9-]+)`\s*\|\s*[^|]*\|\s*`([^`]*)`/);
    if (section === 'inputs' && tm) {
      docInputs.add(tm[1]);
      if (Object.hasOwn(yml.defaults, tm[1])) {
        const docDef = tm[2].replace(/^['"]|['"]$/g, '');
        if (docDef !== '(empty)' || yml.defaults[tm[1]] !== '') {
          assert.equal(docDef, yml.defaults[tm[1]], `Default mismatch for ${tm[1]}`);
        }
      }
    }
    const om = line.match(/^\|\s*`([a-z0-9-]+)`\s*\|/);
    if (section === 'outputs' && om) {
      docOutputs.add(om[1]);
    }
  }

  for (const input of yml.inputs) {
    assert.ok(docInputs.has(input), `README.md Inputs table missing action.yml input "${input}"`);
  }
  for (const output of yml.outputs) {
    assert.ok(docOutputs.has(output), `README.md Outputs table missing action.yml output "${output}"`);
  }
});

test('executable docs contract: lockstep version parity, canonical URLs, exit codes, free-tier cap, and honest claims', () => {
  const pkg = JSON.parse(readRel('package.json'));
  const runnerSrc = readRel('lib/action_runner.mjs');
  const ymlRaw = readRel('action.yml');
  const yml = parseActionYml(ymlRaw);
  const readme = readRel('README.md');
  const commercial = readRel('COMMERCIAL.md');
  const securityMd = readRel('SECURITY.md');

  // Lockstep version parity across package.json, ACTION_VERSION, and formatSarif default
  assert.equal(ACTION_VERSION, pkg.version, 'ACTION_VERSION must match package.json version in lockstep');
  const defaultSarif = JSON.parse(formatSarif({ manifestSha256: '0'.repeat(64), violations: [] }));
  assert.equal(
    defaultSarif.runs[0].tool.driver.version,
    pkg.version,
    'formatSarif default toolVersion must match package.json version in lockstep'
  );

  // Canonical URLs across package.json, SARIF, runtime, README, and COMMERCIAL
  const canonicalSite = 'https://releaseledger-cli.revclamp.com/';
  assert.equal(pkg.homepage, canonicalSite, 'package.json homepage must point to canonical trust center');
  assert.equal(defaultSarif.runs[0].tool.driver.informationUri, canonicalSite, 'SARIF informationUri must match canonical site');
  assert.ok(readme.includes(canonicalSite), 'README.md must link canonical site');
  assert.ok(commercial.includes(canonicalSite), 'COMMERCIAL.md must link canonical site');

  const allCheckedTexts = [
    ['package.json', readRel('package.json')],
    ['README.md', readme],
    ['COMMERCIAL.md', commercial],
    ['SECURITY.md', securityMd],
    ['action.yml', ymlRaw],
    ['lib/action_runner.mjs', runnerSrc],
    ['lib/attestation_engine.mjs', readRel('lib/attestation_engine.mjs')],
    ['lib/license_engine.mjs', readRel('lib/license_engine.mjs')],
  ];
  for (const [label, text] of allCheckedTexts) {
    assert.equal(
      text.includes('https://tools.revclamp.com/release-attestation/'),
      false,
      `${label} must not reference legacy tools.revclamp.com/release-attestation/ URL`
    );
    assert.equal(
      text.includes('https://revclamp.com/apps'),
      false,
      `${label} must not reference legacy revclamp.com/apps URL`
    );
  }
  for (const [label, text] of [
    ['README.md', readme],
    ['COMMERCIAL.md', commercial],
    ['SECURITY.md', securityMd],
    ['action.yml', ymlRaw],
  ]) {
    assert.equal(/\bSBOM\b/i.test(text), false, `${label} must not claim SBOM functionality`);
  }
  assert.ok(securityMd.includes('security@apps.revclamp.com'), 'SECURITY.md must use security@apps.revclamp.com');
  assert.equal(securityMd.includes('support@apps.revclamp.com'), false, 'SECURITY.md must not use support@apps.revclamp.com');

  const freeCap = Number(runnerSrc.match(/export\s+const\s+FREE_MAX_ARTIFACTS\s*=\s*(\d+)/)?.[1]);
  assert.equal(freeCap, 25);
  assert.ok(ymlRaw.includes(`${freeCap} `), `action.yml must state ${freeCap} artifacts`);
  assert.ok(commercial.includes(`above ${freeCap} artifacts`), `COMMERCIAL.md must match ${freeCap}-artifact boundary`);

  for (const code of ['0', '1', '2']) {
    assert.ok(yml.exitDesc.includes(code), `action.yml exit-code description missing ${code}`);
    assert.ok(readme.includes(`\`${code}\``), `README.md missing exit code ${code}`);
  }
  for (const fmt of ['sarif-file', 'markdown-out']) {
    assert.ok(yml.inputs.includes(fmt), `action.yml missing format input ${fmt}`);
    assert.ok(readme.includes(fmt), `README.md missing format input ${fmt}`);
  }
  assert.ok(/0 bytes|zero[- ]egress/i.test(ymlRaw), 'action.yml must state zero-egress default');
  assert.ok(/zero[- ]egress/i.test(readme), 'README.md must state zero-egress default');
});
