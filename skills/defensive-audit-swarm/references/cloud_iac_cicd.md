# Domain Playbook: `container-config` (Cloud, IaC, Containers, Kubernetes, CI/CD & Supply Chain)

Strictly defensive, read-only audit checklist covering Docker, Kubernetes, Terraform/OpenTofu, CloudFormation/SAM, Bicep/ARM, CI/CD pipelines, reverse proxies, runtime config, and software supply chain. Cite exact `file_path:start_line-end_line`, verbatim code, and CWE.

---

## Primary Vulnerability Classes (`finding_kind: "vulnerability"`)

### 1. Containers & Docker Runtime (`CWE-250`, `CWE-284`, `CWE-532`)
- **Container escape / host takeover:** `privileged: true`, `/var/run/docker.sock` or containerd/CRI socket mounts, `network_mode: host`, `pid: host`, `ipc: host`, `uts: host`, or writable sensitive host bind mounts (`/`, `/etc`, `/proc`, `/sys`, `/root`).
- **Dangerous Linux capabilities:** Adding `SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `DAC_READ_SEARCH`, `NET_ADMIN`, `NET_RAW` (when unneeded), or `ALL`.
- **Root runtime & privilege escalation:** Running app processes as `USER root` / `runAsUser: 0` in production images or allowing `allowPrivilegeEscalation: true` / setuid binaries.
- **Build-time secret leakage (`CWE-798`, `CWE-312`):** Passing secrets via Dockerfile `ARG`/`ENV` (persisted in image layers and `docker history`) instead of BuildKit `--mount=type=secret`; `COPY . .` without `.dockerignore` bundling `.env`, `.git`, or private keys.
- **Unverified remote code execution during build (`CWE-494`, `CWE-829`):** `curl ... | sh` / `wget ... | bash` without cryptographic checksum verification or pinned immutable release artifacts.

### 2. Kubernetes & Orchestration (`CWE-269`, `CWE-284`, `CWE-732`)
- **RBAC privilege escalation:** `ClusterRole`/`Role` granting `cluster-admin`, wildcard `verbs: ["*"]` / `resources: ["*"]`, cluster-wide `secrets` (`get`/`list`/`watch`), `pods/exec`, `pods/attach`, `nodes/proxy`, `impersonate`, `bind`, `escalate`, or `create`/`patch` on `clusterrolebindings`, `roles`, `mutatingwebhookconfigurations`, or `deployments`.
- **Pod Security violations:** `hostPath` volumes, `hostNetwork`/`hostPID`/`hostIPC: true`, `privileged: true`, `allowPrivilegeEscalation: true`, `seccompProfile: Unconfined`, or `automountServiceAccountToken: true` on internet-facing pods bound to privileged ServiceAccounts.
- **Ingress & Network exposure:** Internal admin/metrics/DB services exposed via `LoadBalancer`/`NodePort`; NGINX Ingress annotation injection (`configuration-snippet`, `server-snippet`, `lua-resty-*` `CWE-94`) allowing Lua/config injection; absent NetworkPolicies isolating sensitive control planes or multi-tenant namespaces.
- **Plaintext secrets in GitOps manifests (`CWE-798`):** Unencrypted Kubernetes `Secret` `data:`/`stringData:` committed directly to Git instead of ExternalSecrets/SealedSecrets/SOPS/KMS.

### 3. Cloud IAM, Networking & IaC — AWS / GCP / Azure (`CWE-269`, `CWE-284`, `CWE-441`, `CWE-311`)
- **IAM privilege escalation chains:** Policies granting `iam:PassRole` paired with compute/serverless creation (`lambda:CreateFunction`, `ec2:RunInstances`, `ecs:RunTask`, `glue:CreateDevEndpoint`, `sagemaker:CreateNotebookInstance`), or `iam:Attach*Policy`, `iam:Put*Policy`, `iam:CreatePolicyVersion`, `iam:CreateAccessKey`, `iam:UpdateAssumeRolePolicy`, `sts:AssumeRole` with `Resource: "*"`.
- **Wildcard IAM & cross-account Confused Deputy (`CWE-441`):** `Action: "*"` / `Resource: "*"` / `Principal: "*"` on IAM, S3, KMS, SQS, SNS, Lambda, or ECR policies; cross-account `sts:AssumeRole` trust policies missing `sts:ExternalId` or restricting conditions; GitHub/GitLab OIDC trust policies using wildcard `sub` claims (e.g., `repo:org/*` or missing branch/environment restriction).
- **Instance metadata SSRF exposure (IMDSv1):** EC2 instances / Launch Templates / ASGs not enforcing IMDSv2 (`http_tokens = "required"`), or GKE clusters enabling legacy metadata endpoints (`disable-legacy-endpoints = "false"`).
- **Public data & network exposure:** Public S3/GCS/Azure Blob storage (`acl = "public-read"`, disabled Block Public Access, `allUsers`/`allAuthenticatedUsers`); `0.0.0.0/0` or `::/0` ingress on management/data ports (SSH 22, RDP 3389, MySQL 3306, Postgres 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200, K8s API 6443); `publicly_accessible = true` on RDS/CloudSQL.
- **Missing encryption & Terraform state leaks (`CWE-311`, `CWE-312`):** Unencrypted databases/buckets/EBS/KMS keys with `Principal: "*"`; unencrypted Terraform remote state backends; secrets hardcoded in `.tfvars`, `locals`, or `output` blocks without `sensitive = true`.

### 4. CI/CD Pipelines — GitHub Actions, GitLab CI, Jenkins, CircleCI (`CWE-78`, `CWE-829`, `CWE-269`, `CWE-522`)
- **Untrusted expression / script injection (`CWE-78`):** Interpolating untrusted event fields (`github.event.issue.title`, `issue.body`, `comment.body`, `pull_request.title`, `pull_request.head.ref`, `workflow_dispatch` inputs, `head_commit.message`) directly inside `run:` shell commands or inline scripts instead of passing via `env:`.
- **Privileged PR execution (`pull_request_target` / `workflow_run`):** Checking out untrusted PR head (`github.event.pull_request.head.sha` / `head.ref`) inside `pull_request_target` and executing build/test/lint/npm/make scripts with repo write tokens or secrets; downloading untrusted artifacts from `workflow_run` and executing/extracting them in a privileged workflow (artifact poisoning).
- **`GITHUB_ENV` / `GITHUB_PATH` injection (`CWE-426`, `CWE-78`):** Writing unsanitized user/PR-controlled values into `$GITHUB_ENV` or `$GITHUB_PATH` (allowing `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, or PATH hijacking).
- **Over-privileged tokens & secret exfiltration:** `permissions: write-all` or broad `id-token: write` / `contents: write` / `packages: write`; passing secrets or write-scoped `GITHUB_TOKEN` (`persist-credentials: true`) to unpinned mutable third-party actions (`@main`, `@master`, `@v1` instead of a full 40-char commit SHA); echoing secrets into logs/artifacts.
- **Self-hosted runners on public repos:** Public/fork PR triggers (`pull_request`, `issue_comment`) targeting `runs-on: self-hosted`, enabling persistent compromise of runner hosts and lateral movement into internal networks.
- **GitLab CI / Jenkins / Buildkite:** Exposing protected deploy variables to unprotected MR branches, privileged `docker:dind` on untrusted MR pipelines, Jenkinsfile `sh "... ${params.X}"` Groovy string interpolation injection, or untrusted Jenkinsfile execution on controller nodes.

### 5. Software Supply Chain & Build Security (`CWE-829`, `CWE-1104`, `CWE-494`)
- **Remote script execution in build/release scripts:** `curl`/`wget` piped to `bash`/`sh` or executing downloaded installers from mutable branches (`main`/`master`) without SHA-256 verification.
- **Dependency confusion & registry hijacking (`CWE-427`):** Private/internal package names installed alongside public registries (`--extra-index-url` in pip instead of `--index-url` + private mirror; unscoped npm packages without `.npmrc` registry pinning).
- **Suspicious install/build hooks:** Arbitrary network calls, shell execution, or file exfiltration in `package.json` (`preinstall`/`postinstall`/`prepare`), `setup.py` (`cmdclass`), `pyproject.toml` custom build backends, or `Makefile` targets.
- **Reachable vulnerable or EOL vendored dependencies:** Known high/critical CVEs in direct/reachable dependencies or vendored EOL libraries (e.g., jQuery 1.x, legacy OpenSSL/XML parsers) shipped in production bundles.

### 6. Runtime, Reverse Proxy & Web Server Configuration (`CWE-489`, `CWE-942`, `CWE-290`, `CWE-22`)
- **Debug / profiler / admin interfaces exposed in production:** `DEBUG = True`, Flask/Werkzeug interactive debugger, Django debug toolbar, Go `/debug/pprof`, Spring Boot `/actuator/*` (especially `env`, `heapdump`, `jolokia`, `shutdown`), GraphQL playground/introspection on privileged APIs, or hardcoded default admin credentials.
- **Trusted proxy & IP header spoofing (`CWE-290`):** Trusting `X-Forwarded-For` (leftmost IP), `X-Real-Ip`, or `Forwarded` unconditionally without validating the immediate peer against trusted proxy CIDRs—bypassing IP allowlists (`INTERNAL_IPS`), admin restrictions, or rate limiters.
- **Host header & CORS misconfiguration (`CWE-942`, `CWE-644`):** `ALLOWED_HOSTS = ["*"]` enabling password-reset/cache poisoning via `Host`/`X-Forwarded-Host`; `Access-Control-Allow-Origin: *` or reflected `Origin` paired with `Access-Control-Allow-Credentials: true` (or regex `Origin` allowlists without anchors/escaped dots like `evil-example.com`).
- **Reverse proxy path confusion (`CWE-22`):** NGINX `location /static { alias /var/www/static/; }` off-by-slash traversal, `merge_slashes off` auth bypasses, or inconsistent path decoding between proxy and backend.

---

## Defense-in-Depth Hardening Notes (`finding_kind: "hardening_note"`)
- Missing `HEALTHCHECK`, `read_only: true`, `cap_drop: [ALL]`, or `pids_limit` when container already runs as non-root with narrow exposure.
- Missing explicit `permissions:` block on low-risk read-only workflows (mark `needs_validation` if repository default `GITHUB_TOKEN` policy is unknown from source).
- Unpinned third-party actions (`@v4`) on read-only, secret-less lint/docs workflows where impact is bounded.
- Missing secondary browser headers (`Referrer-Policy`, `Permissions-Policy`, `COOP`/`COEP`) when no concrete exploitation path exists.
- Dev-only/build-time-only transitive npm/pip CVEs not shipped in production runtime artifacts.

## False Positives & Calibration Checks
- Verify whether a Dockerfile, Compose file, Terraform module, or `testserver.py` is **dev/test/CI-only** versus production deployment before assigning High/Critical severity.
- Check whether CI `workflow_dispatch` or `release` triggers are restricted to maintainers (`github.actor` / protected environments / tag protection) and calibrate severity accordingly.
- For SCA CVEs, check first-party **reachability** (is the package imported and the vulnerable code path called, or is it dev-only/unused?).
