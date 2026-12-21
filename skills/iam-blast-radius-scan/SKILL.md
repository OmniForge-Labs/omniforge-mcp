---
name: iam-blast-radius-scan
description: >-
  Check Terraform (AWS, Google Cloud, Azure), CloudFormation/CDK and Kubernetes RBAC changes for
  privilege-escalation paths with Blastwall before opening an infrastructure pull request. Use when
  editing IAM policies, roles or trust relationships, Kubernetes Roles, ClusterRoles or bindings,
  or Helm and Kustomize manifests.
---

# Check infrastructure changes for privilege escalation

## When to run

- Before opening or updating a pull request that changes IAM policies, roles or trust relationships, or
  Kubernetes Roles, ClusterRoles and their bindings.
- When adopting Blastwall in an existing repository: record a baseline first (below).

## How

1. Produce the input.
   - Terraform: `terraform plan -out tfplan && terraform show -json tfplan > tfplan.json`
   - Helm or Kustomize: render to YAML first (`helm template …`, `kustomize build …`).
   - CloudFormation or CDK: the template, or the `cdk synth` output.
2. Call the `blast_radius_scan` tool with `plan` set to the file or directory and `markdown: true`.
   - For a changed Kubernetes or CloudFormation file, pass the previous version as `base`. Terraform plans
     compare with their prior state on their own.
   - For manifests applied with `kubectl apply -n <namespace>`, pass `namespace`.
3. Exit code 2 (FAIL) means the change adds an escalation path, raises the cost of fixing them or reaches a
   new target. The "Minimum-weight fix" table lists the grants to change and what to check.
   Make the narrowest change that keeps the access the workload needs, regenerate the input and scan again.
   Do not remove permissions a workload depends on just to pass. Ask the user when unsure.
4. Mention the result in the pull request description.

## Existing infrastructure

Some controllers need broad access. Run `init_baseline` once, review the recorded paths with the user and
commit the `.omniforge.toml`. Later scans then fail only on new paths.

## In CI

To enforce the check on every pull request, generate the GitHub Actions workflow at
https://omniforge.biz/#github-actions. It sets the permissions each job needs. Follow
https://omniforge.biz/docs#github-actions for private repositories and other CI providers.
