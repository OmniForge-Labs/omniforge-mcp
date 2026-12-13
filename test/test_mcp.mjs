// End-to-end checks: signed download, refusal of tampered files, and the MCP protocol over stdio.
// Needs network access to GitHub. Run with: node --test test/
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, before, describe, test } from 'node:test';
import { downloadReleaseFiles, platformAsset, SCANNER_TAG, verifyDownloadedRelease } from '../src/verify.mjs';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'omniforge-mcp-test-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

describe('scanner download verification', () => {
  const asset = platformAsset();
  const good = path.join(tmp, 'release');

  before(async () => {
    fs.mkdirSync(good);
    await downloadReleaseFiles(good, asset);
  });

  const tampered = (name, change) => {
    const dir = fs.mkdtempSync(path.join(tmp, 'tampered-'));
    for (const f of fs.readdirSync(good)) fs.copyFileSync(path.join(good, f), path.join(dir, f));
    change(path.join(dir, name));
    return dir;
  };

  test('accepts the signed release', () => {
    verifyDownloadedRelease(good, asset);
  });

  test('refuses a modified archive', () => {
    const dir = tampered(asset, (f) => fs.appendFileSync(f, 'x'));
    assert.throws(() => verifyDownloadedRelease(dir, asset), /Signature verification failed/);
  });

  test('refuses a different release key', () => {
    const dir = tampered('release.ofpub', (f) => fs.writeFileSync(f, 'X' + fs.readFileSync(f, 'utf8')));
    assert.throws(() => verifyDownloadedRelease(dir, asset), /pinned OmniForge release key/);
  });

  test('refuses a different verification tool', () => {
    const dir = tampered('omniforge-trust.mjs', (f) => fs.appendFileSync(f, '\n'));
    assert.throws(() => verifyDownloadedRelease(dir, asset), /pinned digest/);
  });
});

// Inside GitHub Actions the free scanner runs only as a verified public job (the two read-only steps at
// https://omniforge.biz/docs#github-actions), so live scans are checked locally and skipped in CI.
const inActions = process.env.GITHUB_ACTIONS === 'true' ? 'live scans need the verified public-job steps in GitHub Actions' : false;

describe('MCP server over stdio', () => {
  const home = path.join(tmp, 'home');
  const fixture = path.join(tmp, 'rbac.yaml');
  let child;
  let rpc;

  before(() => {
    fs.mkdirSync(home);
    fs.writeFileSync(fixture, `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: dev-cluster-admin
subjects:
  - kind: ServiceAccount
    name: ci-deployer
    namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
`);
    const env = { ...process.env, HOME: home };
    delete env.OMNIFORGE_BIN;
    child = spawn(process.execPath, [path.resolve('src/server.mjs')], { env, stdio: ['pipe', 'pipe', 'inherit'] });
    const pending = new Map();
    readline.createInterface({ input: child.stdout }).on('line', (line) => {
      const msg = JSON.parse(line);
      pending.get(msg.id)?.(msg);
      pending.delete(msg.id);
    });
    let nextId = 1;
    rpc = (method, params = {}) =>
      new Promise((resolve) => {
        const id = nextId++;
        pending.set(id, resolve);
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      });
  });
  after(() => child?.kill());

  test('negotiates the protocol revision', async () => {
    const known = await rpc('initialize', { protocolVersion: '2025-06-18', clientInfo: { name: 'test', version: '1' } });
    assert.equal(known.result.protocolVersion, '2025-06-18');
    assert.equal(known.result.serverInfo.version, '1.4.3');
    const unknown = await rpc('initialize', { protocolVersion: '1999-01-01' });
    assert.equal(unknown.result.protocolVersion, '2025-11-25');
  });

  test('lists the three tools', async () => {
    const res = await rpc('tools/list');
    assert.deepEqual(res.result.tools.map((t) => t.name), ['blast_radius_scan', 'init_baseline', 'verify_cert']);
  });

  test('installs the verified scanner and finds the cluster-admin binding', { skip: inActions }, async () => {
    const res = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: fixture, markdown: true, no_config: true } });
    assert.equal(res.result.isError, false, JSON.stringify(res));
    const text = res.result.content[0].text;
    assert.match(text, /dev-cluster-admin/);
    assert.match(text, /omniforge exit code [02]/);
    const installed = path.join(home, '.cache', 'omniforge', SCANNER_TAG);
    assert.ok(fs.existsSync(path.join(installed, 'omniforge')));
    assert.ok(fs.existsSync(path.join(installed, 'BINARY-NOTICE.txt')));
    assert.deepEqual(fs.readdirSync(path.join(home, '.cache', 'omniforge')), [SCANNER_TAG], 'no leftover download folders');
  });

  test('passes the namespace and graph export options', { skip: inActions }, async () => {
    const graph = path.join(tmp, 'scan.hgr');
    const res = await rpc('tools/call', {
      name: 'blast_radius_scan',
      arguments: { plan: fixture, namespace: 'ci', emit_hgr: graph, no_config: true },
    });
    assert.equal(res.result.isError, false, JSON.stringify(res));
    assert.ok(fs.existsSync(graph), 'graph file written');
  });

  test('reports missing parameters and unknown tools as errors', async () => {
    const missing = await rpc('tools/call', { name: 'blast_radius_scan', arguments: {} });
    assert.match(missing.error.message, /Missing required parameter: plan/);
    const unknown = await rpc('tools/call', { name: 'nope', arguments: {} });
    assert.equal(unknown.error.code, -32602);
  });
});
