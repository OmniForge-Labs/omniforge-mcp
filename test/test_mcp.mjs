import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';

const serverPath = path.resolve('src/server.mjs');

// Create a small synthetic K8s RBAC YAML fixture with an obvious cluster-admin escalation
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'omniforge-mcp-test-'));
const k8sPath = path.join(tmpDir, 'vuln_rbac.yaml');
fs.writeFileSync(
  k8sPath,
  `apiVersion: rbac.authorization.k8s.io/v1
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
`
);

const child = spawn(process.execPath, [serverPath], {
  env: { ...process.env },
  stdio: ['pipe', 'pipe', 'pipe'],
});

let stderr = '';
child.stderr.on('data', (d) => {
  stderr += d.toString();
});

const rl = readline.createInterface({ input: child.stdout });
const pending = new Map();
rl.on('line', (line) => {
  const msg = JSON.parse(line);
  if (msg.id !== undefined && pending.has(msg.id)) {
    const resolve = pending.get(msg.id);
    pending.delete(msg.id);
    resolve(msg);
  }
});

let nextId = 1;
function rpc(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
}

try {
  // 1. initialize
  const initRes = await rpc('initialize', {
    protocolVersion: '2024-11-05',
    clientInfo: { name: 'test-client', version: '1.0.0' },
  });
  assert.equal(initRes.result.serverInfo.name, 'omniforge-mcp');
  console.log('PASS initialize:', initRes.result.serverInfo);

  // 2. tools/list
  const listRes = await rpc('tools/list');
  const names = listRes.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    'blast_radius_scan',
    'init_baseline',
    'verify_cert',
    'fault_tree_analyze',
  ]);
  console.log('PASS tools/list:', names.join(', '));

  // 3. live tools/call -> blast_radius_scan on K8s fixture
  const scanRes = await rpc('tools/call', {
    name: 'blast_radius_scan',
    arguments: { plan: k8sPath, markdown: true, fail_on_increase: false },
  });
  assert.equal(scanRes.result.isError, false, `Unexpected tool error: ${JSON.stringify(scanRes)}`);
  const text = scanRes.result.content[0].text;
  assert.ok(text.includes('cluster-admin') || text.includes('dev-cluster-admin'), 'Expected cluster-admin finding in output');
  assert.ok(text.includes('Surgical') || text.includes('Minimum'), 'Expected surgical/minimum fix in output');
  console.log('PASS tools/call blast_radius_scan (K8s cluster-admin caught & surgical fix returned)');
} finally {
  child.kill();
  fs.rmSync(tmpDir, { recursive: true, force: true });
  if (stderr.trim()) {
    console.error('stderr:', stderr);
  }
}
