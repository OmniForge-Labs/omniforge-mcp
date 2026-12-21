#!/usr/bin/env node
/**
 * Blastwall MCP server: JSON-RPC 2.0 over stdio, Node.js standard library only.
 *
 * Lets coding agents check Terraform, CloudFormation and Kubernetes RBAC changes for
 * privilege-escalation paths before they open a pull request. Files are scanned locally
 * and never uploaded. On first use the omniforge binary is downloaded and its release signatures
 * are verified against a pinned key (src/verify.mjs).
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import readline from 'node:readline';
import { installScanner, SCANNER_TAG } from './verify.mjs';

const SERVER_NAME = 'omniforge-mcp';
const SERVER_VERSION = '1.4.3';
// Protocol revisions this server speaks. It answers with the client's revision when listed.
const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];

const LICENCE_NOTE = 'Needs a licence key in OMNIFORGE_LICENSE_KEY';

const TOOLS = [
  {
    name: 'blast_radius_scan',
    description:
      'Check a Terraform plan (terraform show -json), a CloudFormation or CDK template, Kubernetes RBAC manifests (file or directory) ' +
      'or an AWS account snapshot (aws iam get-account-authorization-details) for privilege-escalation paths. Returns the paths, ' +
      'the lowest-cost set of grants to change and the gate result; exit code 2 means the check failed. Files are read locally. ' +
      'Review workload impact before applying a suggested change.',
    inputSchema: {
      type: 'object',
      properties: {
        plan: { type: 'string', description: 'Path to the file or directory to scan.' },
        base: {
          type: 'string',
          description: 'Optional earlier version of the same input to compare against. Terraform plans compare with their prior state automatically.',
        },
        config: { type: 'string', description: 'Optional .omniforge.toml baseline to apply.' },
        no_config: { type: 'boolean', description: 'Ignore any .omniforge.toml.', default: false },
        namespace: {
          type: 'string',
          description: 'Namespace for Kubernetes objects that omit one, for manifests applied with kubectl apply -n.',
        },
        fail_on_increase: {
          type: 'boolean',
          description: 'Fail (exit 2) when the change adds paths, raises the fix cost or reaches a new target.',
          default: true,
        },
        markdown: { type: 'boolean', description: 'Return the Markdown pull-request summary instead of JSON.', default: false },
        emit_hgr: { type: 'string', description: 'Optional path to save the permission graph (.hgr) for independent verification.' },
        sarif_out: { type: 'string', description: `Optional SARIF 2.1.0 output path. ${LICENCE_NOTE} (Team, Business or Enterprise).` },
        emit_cert: {
          type: 'string',
          description: `Optional path for a certificate of the count of minimal fixes. ${LICENCE_NOTE} (Business or Enterprise). Save the graph with emit_hgr in the same scan.`,
        },
      },
      required: ['plan'],
    },
  },
  {
    name: 'init_baseline',
    description:
      'Record the escalation paths that existing infrastructure already has in a reviewable .omniforge.toml baseline, ' +
      'so later checks fail only on new paths. Review the recorded paths before committing the file.',
    inputSchema: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'Path to a Terraform plan, CloudFormation template, or Kubernetes manifest or directory.' },
        output: { type: 'string', description: 'Where to write the baseline.', default: '.omniforge.toml' },
      },
      required: ['target'],
    },
  },
  {
    name: 'verify_cert',
    description:
      'Check a certificate written with emit_cert against the permission graph saved with emit_hgr in the same scan. ' +
      'The check validates the certificate instead of repeating the search. For a fully independent check, use the ' +
      'open-source verifier at https://github.com/OmniForge-Labs/omniforge-verifier.',
    inputSchema: {
      type: 'object',
      properties: {
        cert_path: { type: 'string', description: 'Path to the certificate JSON.' },
        input_path: { type: 'string', description: 'Path to the .hgr graph from the same scan.' },
      },
      required: ['cert_path', 'input_path'],
    },
  },
];

function scannerPath() {
  const override = process.env.OMNIFORGE_BIN;
  if (!override) return installScanner();
  let stat;
  try {
    stat = fs.statSync(override);
  } catch {
    throw new Error(`OMNIFORGE_BIN points to a missing file: ${override}`);
  }
  if (!stat.isFile()) throw new Error(`OMNIFORGE_BIN is not a regular file: ${override}`);
  try {
    fs.accessSync(override, fs.constants.X_OK);
  } catch {
    throw new Error(`OMNIFORGE_BIN is not executable: ${override}`);
  }
  return Promise.resolve(override);
}

function commandLine(name, args) {
  const str = (key) => {
    if (typeof args[key] !== 'string' || !args[key]) throw new Error(`Missing required parameter: ${key}`);
    return args[key];
  };
  const opt = (flag, key, out) => {
    if (typeof args[key] === 'string' && args[key]) out.push(flag, args[key]);
  };
  if (name === 'blast_radius_scan') {
    const out = ['blast-radius', str('plan')];
    opt('--base', 'base', out);
    if (args.no_config === true) out.push('--no-config');
    else opt('--config', 'config', out);
    opt('--namespace', 'namespace', out);
    if (args.fail_on_increase !== false) out.push('--fail-on-increase');
    if (args.markdown === true) out.push('--markdown');
    opt('--emit-hgr', 'emit_hgr', out);
    opt('--sarif', 'sarif_out', out);
    opt('--emit-cert', 'emit_cert', out);
    return out;
  }
  if (name === 'init_baseline') {
    return ['init-baseline', str('target'), '-o', typeof args.output === 'string' && args.output ? args.output : '.omniforge.toml'];
  }
  if (name === 'verify_cert') return ['verify-cert', str('cert_path'), str('input_path')];
  return null;
}

async function callTool(name, args = {}) {
  const cli = commandLine(name, args);
  if (!cli) return null;
  let bin;
  try {
    bin = await scannerPath();
  } catch (err) {
    return { content: [{ type: 'text', text: `Could not prepare Blastwall ${SCANNER_TAG} (the omniforge binary): ${err.message}` }], isError: true };
  }
  const run = spawnSync(bin, cli, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  const code = run.status ?? 1;
  // Exit 2 from a scan is a result (the gate failed), not a tool error.
  const isError = code !== 0 && !(name === 'blast_radius_scan' && code === 2);
  const parts = [
    run.stdout?.trim(),
    run.stderr?.trim() && `stderr:\n${run.stderr.trim()}`,
    run.error && `Could not run the omniforge binary: ${run.error.message}`,
    `omniforge exit code ${code}${code === 2 && !isError ? ' (check failed)' : ''}`,
  ];
  return { content: [{ type: 'text', text: parts.filter(Boolean).join('\n\n') }], isError };
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handleRequest({ id, method, params }) {
  if (id === undefined || id === null) return; // notifications need no response
  try {
    if (method === 'initialize') {
      const requested = params?.protocolVersion;
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
          capabilities: { tools: {} },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
        },
      });
    } else if (method === 'ping') {
      send({ jsonrpc: '2.0', id, result: {} });
    } else if (method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    } else if (method === 'tools/call') {
      const result = await callTool(params?.name, params?.arguments);
      if (result) send({ jsonrpc: '2.0', id, result });
      else send({ jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${params?.name}` } });
    } else {
      send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
    }
  } catch (err) {
    send({ jsonrpc: '2.0', id, error: { code: -32602, message: err instanceof Error ? err.message : String(err) } });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch (err) {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
    return;
  }
  void handleRequest(req ?? {});
});
