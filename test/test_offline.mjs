// Offline fail-closed and pre-installed binary checks for omniforge-mcp.
// Needs zero network access. Run with: node --test test/test_offline.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { after, describe, test } from 'node:test';
import { installScanner, platformAsset, SCANNER_TAG, verifyDownloadedRelease } from '../src/verify.mjs';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'omniforge-mcp-offline-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function startServer(extraEnv = {}) {
  const env = { ...process.env, ...extraEnv };
  if (!('OMNIFORGE_BIN' in extraEnv)) delete env.OMNIFORGE_BIN;
  const child = spawn(process.execPath, [path.resolve('src/server.mjs')], {
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const pending = new Map();
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    const msg = JSON.parse(line);
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  let nextId = 1;
  const rpc = (method, params = {}) =>
    new Promise((resolve) => {
      const id = nextId++;
      pending.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  return { child, rpc };
}

function makeFakeScanner(dir, name = 'omniforge') {
  const bin = path.join(dir, name);
  fs.writeFileSync(
    bin,
    `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === 'blast-radius') {
  if (args.includes('fail.json')) {
    process.stdout.write(JSON.stringify({ gate_status: 'FAIL', n_escalation_paths: 1 }) + '\\n');
    process.exit(2);
  }
  process.stdout.write(JSON.stringify({ gate_status: 'PASS', n_escalation_paths: 0 }) + '\\n');
  process.exit(0);
}
if (args[0] === 'verify-cert') {
  process.stdout.write(JSON.stringify({ verified: true }) + '\\n');
  process.exit(0);
}
process.stderr.write('unexpected args: ' + args.join(' ') + '\\n');
process.exit(1);
`,
    { mode: 0o755 },
  );
  return bin;
}

describe('offline fail-closed behavior', () => {
  test('installScanner rejects immediately in offline mode when cache is empty', async () => {
    const cacheRoot = path.join(tmp, 'empty-cache');
    const prev = process.env.OMNIFORGE_OFFLINE;
    process.env.OMNIFORGE_OFFLINE = '1';
    try {
      await assert.rejects(
        () => installScanner(cacheRoot),
        new RegExp(`Offline mode.*${SCANNER_TAG}.*OMNIFORGE_BIN`),
      );
      assert.equal(fs.existsSync(cacheRoot), false, 'offline refusal must not create cache directories');
    } finally {
      if (prev === undefined) delete process.env.OMNIFORGE_OFFLINE;
      else process.env.OMNIFORGE_OFFLINE = prev;
    }
  });

  test('verifyDownloadedRelease fails closed on wrong digest without network', () => {
    const dir = fs.mkdtempSync(path.join(tmp, 'bad-digest-'));
    fs.writeFileSync(path.join(dir, 'omniforge-trust.mjs'), 'console.log("tampered");\n');
    fs.writeFileSync(path.join(dir, 'release.ofpub'), 'not-the-pinned-key\n');
    assert.throws(() => verifyDownloadedRelease(dir, platformAsset()), /pinned digest/);
  });

  test('MCP server fails closed offline when pinned binary is missing', async () => {
    const home = fs.mkdtempSync(path.join(tmp, 'home-offline-'));
    const { child, rpc } = startServer({ HOME: home, OMNIFORGE_OFFLINE: '1' });
    try {
      const res = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: 'plan.json' } });
      assert.equal(res.result.isError, true);
      assert.match(res.result.content[0].text, /Offline mode.*OMNIFORGE_BIN/);
      assert.equal(fs.existsSync(path.join(home, '.cache', 'omniforge')), false);
    } finally {
      child.kill();
    }
  });

  test('MCP server fails closed when OMNIFORGE_BIN is missing, a directory, or non-executable', async () => {
    const missingBin = path.join(tmp, 'does-not-exist');
    const dirBin = fs.mkdtempSync(path.join(tmp, 'dir-as-bin-'));
    const nonExecBin = path.join(tmp, 'non-exec');
    fs.writeFileSync(nonExecBin, '#!/bin/sh\nexit 0\n', { mode: 0o644 });

    for (const [override, pattern] of [
      [missingBin, /OMNIFORGE_BIN points to a missing file/],
      [dirBin, /OMNIFORGE_BIN is not a regular file/],
      [nonExecBin, /OMNIFORGE_BIN is not executable/],
    ]) {
      const { child, rpc } = startServer({ OMNIFORGE_BIN: override, OMNIFORGE_OFFLINE: '1' });
      try {
        const res = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: 'plan.json' } });
        assert.equal(res.result.isError, true);
        assert.match(res.result.content[0].text, pattern);
      } finally {
        child.kill();
      }
    }
  });

  test('MCP server runs blast_radius_scan and verify_cert offline with OMNIFORGE_BIN', async () => {
    const binDir = fs.mkdtempSync(path.join(tmp, 'fake-bin-'));
    const bin = makeFakeScanner(binDir);
    const { child, rpc } = startServer({ OMNIFORGE_BIN: bin, OMNIFORGE_OFFLINE: '1' });
    try {
      const passRes = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: 'ok.json' } });
      assert.equal(passRes.result.isError, false);
      assert.match(passRes.result.content[0].text, /"gate_status":"PASS"/);

      const failRes = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: 'fail.json' } });
      assert.equal(failRes.result.isError, false, 'exit code 2 is a gate failure result, not a tool error');
      assert.match(failRes.result.content[0].text, /exit code 2 \(check failed\)/);

      const certRes = await rpc('tools/call', {
        name: 'verify_cert',
        arguments: { cert_path: 'cert.json', input_path: 'scan.hgr' },
      });
      assert.equal(certRes.result.isError, false);
      assert.match(certRes.result.content[0].text, /"verified":true/);
    } finally {
      child.kill();
    }
  });

  test('MCP server uses pre-populated cache offline without OMNIFORGE_BIN', async () => {
    const home = fs.mkdtempSync(path.join(tmp, 'home-cached-'));
    const cachedDir = path.join(home, '.cache', 'omniforge', SCANNER_TAG);
    fs.mkdirSync(cachedDir, { recursive: true });
    makeFakeScanner(cachedDir);

    const { child, rpc } = startServer({ HOME: home, OMNIFORGE_OFFLINE: '1' });
    try {
      const res = await rpc('tools/call', { name: 'blast_radius_scan', arguments: { plan: 'ok.json' } });
      assert.equal(res.result.isError, false);
      assert.match(res.result.content[0].text, /"gate_status":"PASS"/);
    } finally {
      child.kill();
    }
  });
});
