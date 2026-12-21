# Blastwall MCP server

Lets coding agents (Claude Code, Cursor, Codex, Windsurf and other MCP clients) check infrastructure changes
for privilege-escalation paths with Blastwall before they open a pull request.

- Checks Terraform plans (AWS, Google Cloud and Azure), CloudFormation and CDK templates, Kubernetes RBAC
  manifests and AWS account snapshots.
- Files are scanned on your machine and never uploaded. No cloud credentials are needed.
- On first use the server downloads the v1.5.0 `omniforge` binary and verifies its Ed25519 and ML-DSA-65 release
  signatures against a pinned key, as the [install instructions](https://omniforge.biz/docs#install) do.
  It refuses to run anything that fails the check.
- Node.js 22 or newer, standard library only. Linux (x86-64, ARM64) and macOS (Apple silicon, Intel).
  On Windows, use WSL.

## Tools

| Tool | What it does |
|---|---|
| `blast_radius_scan` | Finds escalation paths, the lowest-cost set of grants to change and the gate result (exit code 2 means the check failed). Compares with `base`, or with a Terraform plan's prior state. Options: `config` or `no_config`, `namespace`, `markdown`, `emit_hgr`, and with a licence `sarif_out` and `emit_cert`. |
| `init_baseline` | Records the paths existing infrastructure already has in a reviewable `.omniforge.toml`, so later checks fail only on new ones. |
| `verify_cert` | Checks a certificate against the graph saved in the same scan. For a fully independent check, use the open-source [verifier](https://github.com/OmniForge-Labs/omniforge-verifier). |

A suggested fix narrows access. Review what your workloads need before applying one.

## Setup

```bash
git clone https://github.com/OmniForge-Labs/omniforge-mcp.git
```

Claude Code:

```bash
claude mcp add omniforge -- node /path/to/omniforge-mcp/src/server.mjs
```

Other clients:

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

- `OMNIFORGE_LICENSE_KEY`: a licence key, for SARIF output and certificates. See the [plans](https://omniforge.biz/reasoning#pricing).
- `OMNIFORGE_BIN`: an `omniforge` binary you installed and verified yourself, used instead of the automatic download.
- `OMNIFORGE_OFFLINE`: set to `1` to disable automatic downloads and fail closed if the pinned binary is not already cached or provided via `OMNIFORGE_BIN`.

The verified binary and its licence notice (`BINARY-NOTICE.txt`) are cached in `~/.cache/omniforge/v1.5.0/`.

## Agent skill

Copy [`skills/iam-blast-radius-scan/SKILL.md`](./skills/iam-blast-radius-scan/SKILL.md) into `.claude/skills/`
(or your agent's skills folder) so the agent checks infrastructure changes before opening a pull request.

## In CI

The same Blastwall check runs in GitHub Actions. Generate a workflow with the right permissions on the
[OmniForge site](https://omniforge.biz/#github-actions) and follow the
[setup guide](https://omniforge.biz/docs#github-actions).

## Updating the pinned release

`src/verify.mjs` pins the `omniforge` release, the release key fingerprint and the digest of the verification tool.
Update all three together from the values published with the release, then run `npm test`.
The tests need network access to GitHub.

## Licence

This server and the skill are MIT-licensed. The `omniforge` binary is proprietary. Blastwall is free for local scans
and verified public GitHub jobs. Private repositories, SARIF output and certificates need a
[plan](https://omniforge.biz/reasoning#pricing).
