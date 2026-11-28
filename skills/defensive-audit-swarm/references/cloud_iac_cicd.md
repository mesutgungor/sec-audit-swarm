# Domain Playbook: `container-config` (Containers, IaC, CI/CD & Supply Chain)

Strictly defensive, read-only audit checklist covering Docker, Kubernetes, Terraform, CloudFormation, CI/CD workflows, and dependency manifests.

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)
1. **Privileged Containers & Host Escape (`CWE-250`, `CWE-284`):** Docker Compose `privileged: true`, `/var/run/docker.sock` bind mounts, `network_mode: host`, `pid: host`, or Kubernetes `hostPath` / `allowPrivilegeEscalation: true` / `runAsUser: 0`.
2. **CI/CD Expression Injection & Untrusted PR Execution (`CWE-78`, `CWE-829`):**
   - Interpolating `${{ github.event.issue.title }}`, `${{ github.event.pull_request.head.ref }}`, or comment bodies directly inside `run:` shell blocks.
   - `pull_request_target` workflows checking out `${{ github.event.pull_request.head.sha }}` and running build/test scripts.
   - Over-privileged `permissions: write-all` or unpinned third-party GitHub Actions (`@main` instead of full 40-char commit SHA).
3. **Insecure Runtime & CORS Misconfiguration (`CWE-489`, `CWE-942`):** Production `debug=True` / Werkzeug interactive debugger exposed, or `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`.
4. **Public Cloud Exposure & Wildcard IAM (`CWE-284`, `CWE-732`):** Publicly readable S3/GCS buckets with sensitive data, `0.0.0.0/0` ingress on admin/DB ports (22, 3306, 5432, 6379), or `Action: "*"` / `Resource: "*"` IAM policies.
5. **Supply Chain Install Hooks & Unpinned Dependencies (`CWE-1104`, `CWE-829`):** Suspicious `preinstall`/`postinstall` shell commands in `package.json`, curl-pipe-sh in Dockerfiles, or reachable vulnerable dependencies.

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing `HEALTHCHECK` in Dockerfile, missing `read_only: true` or `cap_drop: [ALL]` when container already runs unprivileged with narrow network exposure.
- Missing secondary browser headers (`Referrer-Policy`, `Permissions-Policy`) when no concrete XSS/clickjacking path exists.
