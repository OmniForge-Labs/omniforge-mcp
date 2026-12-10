---
name: iam-blast-radius-scan
description: >-
  Run deterministic sub-millisecond Terraform IAM (AWS/GCP/Azure), AWS CloudFormation/CDK,
  and Kubernetes/Helm RBAC privilege-escalation checks before opening an infrastructure PR.
  Returns exact #MHS remediation counts, non-breaking surgical policy narrowing guidance,
  and optional MIT-verifiable offline proof bundles with zero cloud credentials.
---

# OmniForge IAM & Kubernetes Blast-Radius Guardrail

Use this skill whenever editing Terraform IAM policies, AWS CloudFormation/CDK templates, Kubernetes RBAC (`ClusterRole`/`Role`/`RoleBinding`/`ClusterRoleBinding`), or Helm/Kustomize manifests.

## When to Run
- Before opening or updating any pull request touching IAM roles, policies, trust relationships, or K8s RBAC.
- When onboarding a legacy repo and freezing approved existing permissions into `.omniforge.toml`.
- When auditing a live AWS IAM snapshot (`aws iam get-account-authorization-details > aws_iam_snapshot.json`) read-only.

## Recommended Workflow

### 1. Via MCP (`omniforge-mcp`)
Call the local `blast_radius_scan` MCP tool (zero cloud credentials, runs locally in `<1 ms`):
- `plan`: path to `tfplan.json` (from `terraform show -json tfplan`), `template.yaml`, or `k8s/` manifest/dir.
- `fail_on_increase: true`, `markdown: true`.

If net-new escalation paths appear (`FAIL`, exit code `2`), apply the **Non-Breaking Surgical Remediation Guidance** returned by OmniForge (e.g., scoping `iam:PassRole` `Resource` + `iam:PassedToService` condition instead of deleting deployment permissions), regenerate the plan, and re-scan until `PASS` (`0` net-new paths).

### 2. Via CLI or GitHub Actions
Add a 4-line PR gate to `.github/workflows/omniforge.yml`:

```yaml
- uses: OmniForge-Labs/blast-radius-action@v1
  with:
    plan: tfplan.json   # or k8s/manifests/ · template.yaml
    comment: 'true'
```

Freeze legacy baselines once with `init_baseline` (`omniforge init-baseline <target> -o .omniforge.toml`) so CI only blocks net-new escalation paths.

## Zero-Trust Proof Verification
Pass `emit_cert: "omniforge.cert.json"` and independently verify any proof bundle via `verify_cert` or in-browser with the open-source 129 KB MIT WebAssembly verifier at `https://www.omniforge.biz/reasoning/#verifier`.
