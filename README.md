# OmniForge MCP Server & Agent Skill (`omniforge-mcp`)

Give your AI coding agents (**Antigravity, Claude Code, Cursor, Codex, Windsurf**) a deterministic, `<1 ms` local security guardrail before they open Terraform, CloudFormation/CDK, or Kubernetes PRs.

- **Zero npm dependencies** (pure Node.js >=18 stdlib, stdio JSON-RPC 2.0).
- **Zero cloud credentials & zero data custody** — wraps the ~1 MB static `omniforge` Rust binary locally (auto-downloads and SHA-256 verifies from [`OmniForge-Labs/blast-radius-action`](https://github.com/OmniForge-Labs/blast-radius-action/releases/latest) into `~/.cache/omniforge/` on first call if `omniforge` is not on `PATH`).
- **Non-breaking surgical fixes** — pinpoints the exact smallest permission narrowing so pipelines stay online while multi-hop admin takeovers (`iam:PassRole` + Lambda, K8s `aggregationRule`, GCP `actAs`, Azure MI) shut down.
- **Zero-trust proofs** — optional standalone `*.cert.json` bundles verifiable offline or in-browser via the open-source 129 KB MIT WebAssembly verifier at [omniforge.biz/reasoning](https://www.omniforge.biz/reasoning/#verifier).

---

## Exposed MCP Tools

| Tool | What It Does |
|---|---|
| `blast_radius_scan` | Scans a local Terraform `show -json` plan, AWS CloudFormation/CDK template, K8s/Helm RBAC YAML (file or dir), or live AWS IAM snapshot for multi-hop privilege escalations (`<1 ms`), returning exact `#MHS`, non-breaking surgical fixes, and optional SARIF/proof certs. |
| `init_baseline` | Freezes existing approved permissions into `.omniforge.toml` so future PR checks only fail on net-new risks. |
| `verify_cert` | Independently verifies any offline OmniForge `#MHS` proof bundle (`*.cert.json`) against its original hypergraph input file. |

*(ISO 26262 Open-PSA `fault-tree`, `bnn-verify`, and Lab 87 `ltf-solve` threshold solvers are shipped separately in the [OmniForge Enterprise Safety & Edge-AI SDK](https://www.omniforge.biz/reasoning/#pricing).)*

---

## Quick Setup

### Clone & Run Locally (Zero `npm install` Needed)

```bash
git clone https://github.com/OmniForge-Labs/omniforge-mcp.git
node omniforge-mcp/src/server.mjs
```

### Add to Claude Code / Cursor / Antigravity / Windsurf MCP Config

```json
{
  "mcpServers": {
    "omniforge": {
      "command": "node",
      "args": ["/path/to/omniforge-mcp/src/server.mjs"]
    }
  }
}
```

Optional environment variables:
- `OMNIFORGE_BIN`: path to a preinstalled local `omniforge` binary (skips first-run download).
- `OMNIFORGE_VERSION`: release tag to fetch (default `v1.2.1`).

---

## Agent Skill (`SKILL.md`)

Copy [skills/iam-blast-radius-scan/SKILL.md](./skills/iam-blast-radius-scan/SKILL.md) into your `.agents/skills/` or `.claude/skills/` directory so your coding agent automatically runs `blast_radius_scan` before opening any IAM or Kubernetes PR.

## GitHub Actions PR Gate

Want the same `<1 ms` check enforced in CI on every PR? Install the official GitHub Marketplace Action (free forever on public repos):
- **Marketplace**: [OmniForge IAM & K8s RBAC Blast-Radius Gate](https://github.com/marketplace/actions/omniforge-iam-k8s-rbac-blast-radius-gate)
- **Live Demo & 129 KB MIT WASM Verifier**: [https://www.omniforge.biz/reasoning/](https://www.omniforge.biz/reasoning/)
- **LLM Summary (`llms.txt`)**: [https://www.omniforge.biz/llms.txt](https://www.omniforge.biz/llms.txt)

## License

This MCP wrapper and `SKILL.md` are MIT-licensed. The downloaded `omniforge` CLI binary is free for local workstation use and unlimited public GitHub repositories; private CI org keys are available at [omniforge.biz/reasoning#pricing](https://www.omniforge.biz/reasoning/#pricing).
