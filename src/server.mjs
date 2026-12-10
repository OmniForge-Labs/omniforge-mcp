#!/usr/bin/env node
/**
 * OmniForge Local MCP Server (Model Context Protocol, JSON-RPC 2.0 over stdio)
 *
 * Zero external npm dependencies (pure Node.js >=18 stdlib).
 * Wraps the ~1 MB static `omniforge` Rust binary locally so AI coding agents
 * (Claude Code, Antigravity, Cursor, Codex, Windsurf) can run deterministic,
 * sub-millisecond IAM/RBAC blast-radius & surgical-remediation checks BEFORE
 * opening a pull request — with zero cloud credentials and zero data custody.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';

const SERVER_NAME = 'omniforge-mcp';
const SERVER_VERSION = '1.2.0';
const PROTOCOL_VERSION = '2024-11-05';
const RELEASE_REPO = process.env.OMNIFORGE_RELEASE_REPO || 'OmniForge-Labs/blast-radius-action';
const RELEASE_VERSION = process.env.OMNIFORGE_VERSION || 'v1.2.0';

function platformAssetName() {
  const plat = process.platform;
  const arch = process.arch;
  if (plat === 'linux' && arch === 'x64') return 'omniforge-linux-x86_64-musl.tar.gz';
  if (plat === 'linux' && arch === 'arm64') return 'omniforge-linux-aarch64-musl.tar.gz';
  if (plat === 'darwin' && arch === 'arm64') return 'omniforge-macos-aarch64.tar.gz';
  if (plat === 'darwin' && arch === 'x64') return 'omniforge-macos-x86_64.tar.gz';
  throw new Error(`Unsupported platform ${plat}/${arch}. Set OMNIFORGE_BIN to a local omniforge binary.`);
}

async function fetchBuffer(url) {
  const res = await fetch(url, {
    redirect: 'follow',
    headers: { 'User-Agent': `${SERVER_NAME}/${SERVER_VERSION}` },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} downloading ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

/**
 * Resolve local `omniforge` binary:
 *  1. OMNIFORGE_BIN env override
 *  2. `omniforge` already on PATH
 *  3. Cached binary at ~/.cache/omniforge/<version>/omniforge
 *  4. Auto-download + SHA-256 verify from OmniForge-Labs/blast-radius-action releases
 */
async function resolveBinary() {
  if (process.env.OMNIFORGE_BIN && fs.existsSync(process.env.OMNIFORGE_BIN)) {
    return process.env.OMNIFORGE_BIN;
  }

  const whichCmd = process.platform === 'win32' ? 'where' : 'which';
  const probe = spawnSync(whichCmd, ['omniforge'], { encoding: 'utf8' });
  if (probe.status === 0 && probe.stdout.trim()) {
    return probe.stdout.trim().split(/\r?\n/)[0];
  }

  const cacheDir = path.join(os.homedir(), '.cache', 'omniforge', RELEASE_VERSION);
  const cachedBin = path.join(cacheDir, 'omniforge');
  if (fs.existsSync(cachedBin)) {
    return cachedBin;
  }

  // Auto-download & SHA-256 verify static binary on first call
  const asset = platformAssetName();
  const baseUrl =
    RELEASE_VERSION === 'latest'
      ? `https://github.com/${RELEASE_REPO}/releases/latest/download`
      : `https://github.com/${RELEASE_REPO}/releases/download/${RELEASE_VERSION}`;

  fs.mkdirSync(cacheDir, { recursive: true });
  const sumsBuf = await fetchBuffer(`${baseUrl}/SHA256SUMS.txt`);
  const sumsText = sumsBuf.toString('utf8');
  const expectedLine = sumsText
    .split(/\r?\n/)
    .find((line) => line.trim().endsWith(` ${asset}`) || line.trim().endsWith(`*${asset}`));
  if (!expectedLine) {
    throw new Error(`Asset ${asset} not listed in SHA256SUMS.txt from ${baseUrl}`);
  }
  const expectedSha = expectedLine.trim().split(/\s+/)[0].toLowerCase();

  const tarBuf = await fetchBuffer(`${baseUrl}/${asset}`);
  const actualSha = createHash('sha256').update(tarBuf).digest('hex').toLowerCase();
  if (actualSha !== expectedSha) {
    throw new Error(`SHA-256 mismatch for ${asset}: expected ${expectedSha}, got ${actualSha}`);
  }

  const tarPath = path.join(cacheDir, asset);
  fs.writeFileSync(tarPath, tarBuf);
  execFileSync('tar', ['-xzf', tarPath, '-C', cacheDir]);
  fs.unlinkSync(tarPath);
  fs.chmodSync(cachedBin, 0o755);
  return cachedBin;
}

function runOmniforge(binPath, args) {
  const res = spawnSync(binPath, args, {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    exitCode: res.status ?? 1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
  };
}

const TOOLS = [
  {
    name: 'blast_radius_scan',
    description:
      'Deterministically scan a local Terraform plan (terraform show -json), AWS CloudFormation/CDK template, Kubernetes/Helm RBAC YAML (file or dir), or live AWS IAM snapshot for multi-hop privilege-escalation chains. Returns exact #MHS count, smallest non-breaking surgical remediation guidance, and optional SARIF/proof bundle in <1 ms with zero cloud credentials.',
    inputSchema: {
      type: 'object',
      properties: {
        plan: {
          type: 'string',
          description: 'Absolute or workspace-relative path to tfplan.json, template.yaml, k8s manifest/dir, or aws_iam_snapshot.json.',
        },
        base: {
          type: 'string',
          description: 'Optional baseline plan/manifest path for diffing (omit for single-file Terraform show -json auto-diff).',
        },
        config: {
          type: 'string',
          description: 'Optional path to .omniforge.toml baseline/allowlist config.',
        },
        fail_on_increase: {
          type: 'boolean',
          description: 'If true, reports gate status FAIL (exit 2) when net-new escalation paths appear.',
          default: true,
        },
        markdown: {
          type: 'boolean',
          description: 'Return concise Markdown PR summary with Non-Breaking Surgical Remediation table instead of JSON.',
          default: false,
        },
        sarif_out: {
          type: 'string',
          description: 'Optional output path for SARIF 2.1.0 report.',
        },
        emit_cert: {
          type: 'string',
          description: 'Optional output path for standalone MIT-verifiable zero-trust proof bundle (*.cert.json).',
        },
      },
      required: ['plan'],
    },
  },
  {
    name: 'init_baseline',
    description:
      'Generate a .omniforge.toml baseline allowlist from an existing Terraform plan, CloudFormation template, or Kubernetes manifest so future CI PR checks only block brand-new privilege-escalation risks.',
    inputSchema: {
      type: 'object',
      properties: {
        target: {
          type: 'string',
          description: 'Path to existing plan.json, cfn.yaml, or k8s manifest/directory.',
        },
        output: {
          type: 'string',
          description: 'Output path for .omniforge.toml (defaults to .omniforge.toml in cwd).',
          default: '.omniforge.toml',
        },
      },
      required: ['target'],
    },
  },
  {
    name: 'verify_cert',
    description:
      'Independently verify an offline OmniForge zero-trust certificate (*.cert.json: #MHS, d-DNNF, Sum-Check, or BNN robustness) against its original input file with zero trust in the solver.',
    inputSchema: {
      type: 'object',
      properties: {
        cert_path: {
          type: 'string',
          description: 'Path to the *.cert.json proof bundle.',
        },
        input_path: {
          type: 'string',
          description: 'Path to the original .hgr, .cnf, or spec.json input file.',
        },
        wmc_exact: {
          type: 'boolean',
          description: 'Verify exact BigRat weighted model count for d-DNNF certificates.',
          default: false,
        },
      },
      required: ['cert_path', 'input_path'],
    },
  },
  {
    name: 'fault_tree_analyze',
    description:
      'Analyze an ISO 26262 / Open-PSA MEF XML fault tree using exact arbitrary-precision rational arithmetic (zero underflow even at 10^-400), returning top-event failure probability, minimal cutsets, and one-pass Birnbaum/RAW/Fussell-Vesely importance.',
    inputSchema: {
      type: 'object',
      properties: {
        xml_path: {
          type: 'string',
          description: 'Path to Open-PSA MEF XML fault tree model.',
        },
        top_gate: {
          type: 'string',
          description: 'Optional top gate name override.',
        },
        importance: {
          type: 'boolean',
          description: 'Include one-pass exact BigRat Birnbaum, RAW & Fussell-Vesely component importance.',
          default: true,
        },
      },
      required: ['xml_path'],
    },
  },
];

async function handleToolCall(name, args = {}) {
  const bin = await resolveBinary();
  let cliArgs = [];

  if (name === 'blast_radius_scan') {
    if (!args.plan) throw new Error('Missing required parameter: plan');
    cliArgs = ['blast-radius', String(args.plan)];
    if (args.base) cliArgs.push('--base', String(args.base));
    if (args.config) cliArgs.push('--config', String(args.config));
    if (args.fail_on_increase !== false) cliArgs.push('--fail-on-increase');
    if (args.markdown) cliArgs.push('--markdown');
    if (args.sarif_out) cliArgs.push('--sarif', String(args.sarif_out));
    if (args.emit_cert) cliArgs.push('--emit-cert', String(args.emit_cert));
  } else if (name === 'init_baseline') {
    if (!args.target) throw new Error('Missing required parameter: target');
    cliArgs = ['init-baseline', String(args.target), '-o', String(args.output || '.omniforge.toml')];
  } else if (name === 'verify_cert') {
    if (!args.cert_path || !args.input_path) {
      throw new Error('Missing required parameters: cert_path and input_path');
    }
    cliArgs = ['verify-cert', String(args.cert_path), String(args.input_path)];
    if (args.wmc_exact) cliArgs.push('--wmc-exact');
  } else if (name === 'fault_tree_analyze') {
    if (!args.xml_path) throw new Error('Missing required parameter: xml_path');
    cliArgs = ['fault-tree', String(args.xml_path)];
    if (args.top_gate) cliArgs.push('--top', String(args.top_gate));
    if (args.importance !== false) cliArgs.push('--importance');
  } else {
    throw new Error(`Unknown tool: ${name}`);
  }

  const out = runOmniforge(bin, cliArgs);
  // Exit codes 0 (PASS) and 2 (PR gate FAIL / escalation detected) are valid structured scan results!
  const isError = out.exitCode !== 0 && !(name === 'blast_radius_scan' && out.exitCode === 2);
  const text = out.stdout.trim() || out.stderr.trim() || `omniforge exited with code ${out.exitCode}`;
  return {
    content: [{ type: 'text', text }],
    isError,
  };
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handleRequest(req) {
  const { id, method, params } = req;

  // Notifications have no id and expect no response
  if (id === undefined || id === null) {
    return;
  }

  try {
    if (method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        },
      });
    } else if (method === 'ping') {
      send({ jsonrpc: '2.0', id, result: {} });
    } else if (method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    } else if (method === 'tools/call') {
      const result = await handleToolCall(params?.name, params?.arguments);
      send({ jsonrpc: '2.0', id, result });
    } else {
      send({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      });
    }
  } catch (err) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    void handleRequest(req);
  } catch (err) {
    send({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: `Parse error: ${err.message}` },
    });
  }
});
