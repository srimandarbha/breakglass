# Day 2 SRE Plugin Use Cases for OpenShift Virtualization

## 1. Purpose & Baseline Pattern

`oc-breakglass` (`oc-vault-ssh`) establishes a reusable pattern for Day 2 SRE CLI plugins on OpenShift Virtualization:

- **Standalone static Go `oc` plugin** (`CGO_ENABLED=0`, zero runtime dependency on external CLI binaries where native Go libraries exist)
- **Regional Vault integration (Approach B)** across independent regional Vaults (`r1`, `r2`, `r3`) with `--config` failover
- **Human authentication via Vault Web UI LDAP + RSA MFA** (env token → `~/.vault-token` → AppRole → hidden interactive prompt; no `--token` CLI flag)
- **Fail-closed ServiceNow Change Request (`CHG`) gate via Kong** (credentials read from Vault KV v2 at `secret/data/ocp-breakglass/kong`, UTC maintenance window validation, CMDB CI matching, `--ttl` clamped to remaining window)
- **Ephemeral, least-privilege access** (no static secrets stored on operators' machines, in shell history, or baked into cluster/VM templates)
- **Structured audit correlation** (`ticket=<CHG>;user=<USER>;<target_type>=<TARGET>` correlated across Vault audit logs, target logs, OpenTelemetry, and Splunk)
- **Control-plane outage resilience** (explicit fallback paths and short API timeouts when `kube-apiserver` is degraded or unreachable)

This document captures **13 companion Day 2 SRE plugin use cases** built on that same foundation, along with detailed functional, security, resilience, and observability requirements.

---

## 2. Portfolio Summary

| # | Domain | Plugin | Priority | API-Down Capable? | Vault Engine / Secret | ServiceNow CI Scope | Risk / Mode |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Access | `oc vm-ssh` | P1 | Partial (via direct/Multus IP) | SSH CA (Guest User CA + Host CA) | Guest VM CI | Interactive shell |
| 2 | Access | `oc vm-console` | P2 | No | KV v2 (Kong creds / recorder creds) | Guest VM CI | Interactive serial/VNC |
| 3 | Access | `oc jit-elevate` | P2 | No | PKI / OIDC / dynamic token | Cluster or namespace CI | Elevated RBAC |
| 4 | Storage & DR | `oc vm-disk-mount` | P2 | No | KV v2 (Kong creds) | Guest VM / PVC CI | RO default; RW gated |
| 5 | Storage & DR | `oc vm-snapshot-guard` | P2 | No | KV v2 (Kong creds) | Guest VM CI | Snapshot / restore |
| 6 | Storage & DR | `oc virt-storage-audit` | P3 | No | KV v2 (Kong creds) | Cluster CI | Dry-run; delete gated |
| 7 | Node & Maintenance | `oc virt-drain` | P1 | No | KV v2 (Kong creds) | Cluster / node CI | Cordon, migrate, drain |
| 8 | Node & Maintenance | `oc bmc` | P1 | **Yes** | KV v2 / dynamic BMC creds | Bare-metal host CI | Power / boot / SOL |
| 9 | Node & Maintenance | `oc virt-diag` | P2 | **Yes** (SSH CA fallback) | SSH CA + KV v2 | Cluster / node CI | Read-only bundle |
| 10 | Networking & CP | `oc vm-pcap` | P3 | Partial (SSH CA fallback) | SSH CA + KV v2 | Guest VM / node CI | Read-only capture |
| 11 | Networking & CP | `oc nmstate-guard` | P3 | Partial (SSH CA fallback) | SSH CA + KV v2 | Cluster / node CI | Diff default; apply gated |
| 12 | Networking & CP | `oc etcd-breakglass` | P2 | **Yes** | SSH CA + KV v2 | Cluster / master CI | RO checks; restore gated |
| 13 | Governance | `oc virt-audit` | P2 | Partial (multi-source) | KV v2 (Kong creds) | Fleet / region | Read-only ledger |

---

## 3. Shared Core Library Requirements

Before building more than two plugins, extract the common logic currently in `main.go` into a shared internal Go package (e.g., `pkg/srecommon`) so every plugin enforces uniform security and audit behavior.

```mermaid
flowchart TB
    subgraph PLUGINS["Day 2 SRE oc Plugins"]
        P1["oc-breakglass / oc-vm-ssh"]
        P2["oc-bmc"]
        P3["oc-virt-drain"]
        P4["oc-jit-elevate / oc-vm-console"]
        P5["oc-virt-diag / oc-virt-audit"]
    end

    subgraph CORE["Shared Core Package (pkg/srecommon)"]
        AUTH["Vault Config & Auth\n(env, --config, MFA prompt)"]
        SNOW["ServiceNow CHG Gate\n(Kong KV v2, CI check, capTTLToWindow)"]
        AUDIT["Audit Metadata Builder\n(ticket, user, region, target, OTel/Splunk)"]
        K8S["API Client Helper\n(short timeouts, fallback hook)"]
        SAFE["Safety Guards\n(--dry-run, confirmation prompt, redaction)"]
    end

    PLUGINS --> CORE
    AUTH --> V["Regional Vaults (r1/r2/r3)"]
    SNOW --> K["Kong -> ServiceNow"]
    AUDIT --> S["Splunk / OTel Collector"]
    K8S --> O["OpenShift / KubeVirt API"]
```

### Shared Functional & Non-Functional Requirements

| ID | Requirement |
| --- | --- |
| CORE-FR-1 | **Vault Config Resolution**: Support `VAULT_ADDR`, `VAULT_NAMESPACE`, `VAULT_CACERT` from environment variables (highest priority) with fallback to `--config` (`key=value` format, default `~/.config/oc-sre/<region>.conf`). Support instant DR failover by switching `--config` to another region (`r1`/`r2`/`r3`). |
| CORE-FR-2 | **Vault Auth Precedence**: Resolve token strictly in order: `VAULT_TOKEN` → `~/.vault-token` → AppRole (`VAULT_ROLE_ID` + `VAULT_SECRET_ID`) → hidden interactive prompt (`term.ReadPassword`). Never accept secrets or tokens as CLI flags. |
| CORE-FR-3 | **ServiceNow CHG Gate**: Fetch Kong connection details (`url`, `api_key`, `bearer_token`) from Vault KV v2 (`secret/data/ocp-breakglass/kong`, KV v1 compatible). Fail closed if `approval != approved`, CMDB CI mismatches `--ci`, or UTC `now ∉ [start_date, end_date]`. Return a validated ticket struct containing remaining window duration. |
| CORE-FR-4 | **TTL Clamping**: Clamp any operator-requested `--ttl` or `--duration` to the remaining ServiceNow window (truncated to whole seconds). Reject requests with `< 1s` remaining or invalid/unparseable timestamps. |
| CORE-FR-5 | **Structured Audit Envelope**: Emit consistent fields (`timestamp_utc`, `plugin`, `version`, `region`, `vault_addr`, `user`, `ticket`, `ci`, `target`, `action`, `outcome`, `duration_ms`, `cert_serial_or_session_id`) to local stderr (human-readable) and optional structured JSON / OTel sink for Splunk ingestion. |
| CORE-FR-6 | **Secret Redaction**: Automatically scrub tokens, `apikey`, `Authorization` headers, BMC passwords, private keys, and kubeconfig credentials from all logs, error messages, and collected diagnostic bundles. |
| CORE-FR-7 | **Safety Defaults**: Read-only/dry-run by default for any plugin that can mutate cluster, node, VM, or storage state. Destructive/write actions require both an approved `--ticket` and explicit `--execute` (or interactive confirmation matching the target name). |
| CORE-FR-8 | **Build & Distribution**: Static Go binaries (`CGO_ENABLED=0 -ldflags="-s -w"`) for `linux/amd64` and `linux/arm64` (plus `darwin/arm64` if operator laptops are used), with `--version`, unit tests (`go test -v -race ./...`), and SHA-256 release checksums. |

---

## 4. Detailed Plugin Use Cases & Requirements

### 4.1 `oc vm-ssh` — Ephemeral Guest OS SSH Access

**Problem Statement**: Guest VMs on OpenShift Virtualization often rely on static `cloud-init` passwords or shared SSH keys baked into golden images. Static credentials drift, leak across cloned templates, and lack ServiceNow `CHG` attribution.

**Goal**: Extend the exact `oc-breakglass` Vault SSH CA model from RHCOS hypervisor nodes to tenant/guest VMs.

**Functional Requirements**
- **FR-1**: Resolve target VM IP/reachability via selectable transport modes: `direct` (Multus / LoadBalancer / VM IP), `service` (KubeVirt Service), or `port-forward` (via OpenShift/KubeVirt API tunnel when no routable IP exists).
- **FR-2**: Generate an ephemeral Ed25519 key pair strictly in RAM and sign it against a dedicated guest Vault SSH CA mount/role (separate from the RHCOS `ssh-ocp-core` CA so blast radius stays isolated).
- **FR-3**: Validate ServiceNow `CHG` against the **VM's own CMDB CI** (not just the cluster CI), with optional cluster-level CI override for platform-wide emergency maintenance.
- **FR-4**: Embed `ticket=<CHG>;user=<USER>;cluster=<CLUSTER>;ns=<NS>;vm=<VM>` into the certificate `key_id`.
- **FR-5**: Enforce strict SSH host verification via guest Host CA (`--host-ca-mount` / `--host-ca-file`) or `known_hosts`.
- **FR-6**: Support native Go SSH interactive PTY, `SIGWINCH`, and clean `SIGINT`/`SIGTERM` handling with zero dependency on `/usr/bin/ssh`.

**Security & Governance Requirements**
- Guest VMs trust the guest User CA public key (injected once via `cloud-init` / golden image hardening / Ansible) and must never share a signing CA with RHCOS `core` nodes.
- Default `--principal` must be a non-root guest user; `root` requires a distinct Vault role gated by a stricter LDAP policy.
- Default `--ttl` capped (e.g., `15m`) and clamped to the ServiceNow window.

**Resilience & Non-Functional Requirements**
- In `direct` mode, bypass `kube-apiserver` immediately if an IP is supplied.
- SSH dial timeout `<= 15s`; API lookup/port-forward setup timeout `<= 5s`.

**Audit & Observability**
- Guest `sshd` logs `VERBOSE` entries with `key_id` and certificate serial forwarded to Splunk.
- Vault audit log correlates LDAP identity → `cert_serial` → VM CI.

**CLI Sketch**
```bash
oc vm-ssh app-vm-01 -n prod-payments \
  --config ~/.config/oc-sre/r1.conf \
  --transport port-forward \
  --mount ssh-ocp-guest --role guest-ops \
  --principal ops --ticket CHG0012345 --ci vm-app-01-prod
```

**Out of Scope**
- Automated onboarding of guest OS images to Vault SSH CA.
- Replacing Ansible/GitOps for guest OS configuration management.

---

### 4.2 `oc vm-console` — Governed VM Serial & VNC Console Access

**Problem Statement**: When a VM fails to boot, hits a kernel panic, or loses networking, SSH is unusable and operators fall back to unrecorded `virtctl console` / `virtctl vnc` or browser consoles without ticket validation.

**Goal**: Gate KubeVirt serial console and VNC subresource access behind ServiceNow `CHG` validation, TTL enforcement, and optional session recording.

**Functional Requirements**
- **FR-1**: Validate ServiceNow `CHG` + VM CI before opening any console stream; clamp session maximum duration to remaining `CHG` window.
- **FR-2**: Support serial console streaming (`--mode serial`) natively over the KubeVirt WebSocket subresource with raw terminal handling and `SIGWINCH`.
- **FR-3**: Support local loopback VNC relay (`--mode vnc`) binding strictly to `127.0.0.1:<ephemeral-port>` for the operator's local VNC viewer; tear down listener automatically when the `CHG` window expires.
- **FR-4**: Record serial console output (timestamped transcript / asciicast) in memory/buffer and ship to an approved object store or SIEM collector on session close (or chunked flush on interval).
- **FR-5**: Automatically terminate active sessions with a graceful warning 60s before TTL expiry.
- **FR-6**: Detect and display whether another operator already holds an active console lock (configurable read-only observe mode if supported, or explicit disconnect confirmation under `--force`).

**Security & Governance Requirements**
- Never bind VNC relay to `0.0.0.0`.
- Scrub potential boot-time/console secrets before writing optional local transcripts; encrypt recordings at rest if uploaded to object storage.
- Short-lived session token / header scoped solely to the target VM's `console`/`vnc` subresource.

**Resilience & Non-Functional Requirements**
- Explicit handling for WebSocket disconnects and retry prompt without restarting CHG approval check if still inside valid window.
- Note in help/docs that this plugin requires `kube-apiserver` / `virt-api` availability; direct operators to `oc bmc` for bare-metal hypervisor hangs.

**Audit & Observability**
- Emit start and end audit events with `ticket`, `user`, `cluster`, `namespace`, `vm`, `mode`, `bytes_tx`, `bytes_rx`, `disconnect_reason`, and `recording_uri`.

**CLI Sketch**
```bash
oc vm-console app-vm-01 -n prod-payments \
  --config ~/.config/oc-sre/r1.conf \
  --mode serial --record \
  --ticket CHG0012345 --ci vm-app-01-prod
```

**Out of Scope**
- Running an always-on browser-based VNC gateway server.

---

### 4.3 `oc jit-elevate` — Just-in-Time Scoped RBAC Elevation

**Problem Statement**: Day 2 engineers often hold standing `cluster-admin` or broad `kubevirt.io:admin` privileges solely to handle rare incidents or scheduled changes, violating least privilege and increasing blast radius.

**Goal**: Keep standing permissions read-only and issue short-lived, ticket-bound elevated credentials scoped to a specific cluster, namespace, or RBAC role strictly for the duration of an approved `CHG` window.

**Functional Requirements**
- **FR-1**: Validate ServiceNow `CHG`, cluster/namespace CI, and requested privilege profile (e.g., `ns-virt-admin`, `cluster-virt-ops`, `cluster-breakglass`).
- **FR-2**: Enforce an allow-list mapping LDAP groups (from Vault identity) → permitted elevation profiles and maximum TTLs.
- **FR-3**: Mint ephemeral credentials (either Vault PKI client certificate signed by a dedicated cluster RBAC CA, or a short-lived ServiceAccount/TokenRequest bound to a temporary `RoleBinding`/`ClusterRoleBinding` with an expiry annotation).
- **FR-4**: Generate an isolated temporary kubeconfig (with `0600` permissions, or in-memory/subshell `KUBECONFIG` injection) without overwriting `~/.kube/config`.
- **FR-5**: Provide `--revoke` to tear down bindings and delete temporary kubeconfig early when work completes ahead of `end_date`.
- **FR-6**: Spawn an optional wrapped subshell (`--exec`) that automatically revokes and wipes the ephemeral kubeconfig on shell exit.

**Security & Governance Requirements**
- Separate signing CA / role per privilege tier; deny elevation if requested profile exceeds operator's Vault LDAP policy.
- Temporary `RoleBinding`/`ClusterRoleBinding` objects carry labels (`sre.ocp/ticket=<CHG>`, `sre.ocp/user=<USER>`, `sre.ocp/expires-at=<RFC3339>`) so a lightweight controller/reaper or `oc virt-audit` can enforce expiry even if the CLI crashes.
- Reject standing/open-ended TTLs; enforce hard max TTL (e.g., `4h`) even when the `CHG` window is longer.

**Resilience & Non-Functional Requirements**
- If revocation fails due to transient API failure, log clear remediation command and rely on server-side token expiry + reaper label.

**Audit & Observability**
- Emit `elevate_granted` and `elevate_revoked` events with `ticket`, `user`, `profile`, `scope`, `expires_at`, and `cert_serial`/`token_jti`.

**CLI Sketch**
```bash
oc jit-elevate \
  --config ~/.config/oc-sre/r1.conf \
  --cluster ocp-prod-01 --namespace prod-payments \
  --profile ns-virt-admin --ttl 45m \
  --ticket CHG0012345 --ci ocp-prod-01 \
  --exec
```

**Out of Scope**
- Replacing OpenShift OAuth / OIDC for normal daily read-only access.

---

### 4.4 `oc vm-disk-mount` — Ephemeral PVC & VM Disk Forensics

**Problem Statement**: Recovering a broken VM disk (corrupted filesystem, bad `/etc/fstab`, broken bootloader, offline log extraction) typically involves hand-crafting ad-hoc debug pods that mount PVCs RW, risk corruption on running VMs, and get left behind in production namespaces.

**Goal**: Automate safe, ephemeral mounting of a stopped VM's PVC or CSI `VolumeSnapshot` into a locked-down debug container with read-only defaults and guaranteed cleanup.

**Functional Requirements**
- **FR-1**: Inspect the target `VirtualMachine` / `VirtualMachineInstance` and **block RW attachment if the VM is running** (unless operating against a cloned `VolumeSnapshot` or read-only snapshot restore).
- **FR-2**: Support `--source pvc:<name>` and `--source snapshot:<name>` (preferred for forensics—automatically creates a temporary clone PVC from the snapshot and deletes it on exit).
- **FR-3**: Mount disks **read-only by default**. Require explicit `--rw` + approved `--ticket` + interactive confirmation to mount read-write.
- **FR-4**: Launch an ephemeral forensic pod from an approved internal image (pinned digest, containing `e2fsprogs`, `xfsprogs`, `qemu-img`, `guestfish`/`libguestfs` or standard tools, non-privileged where possible) labeled with `ticket`, `user`, and `expires-at`.
- **FR-5**: Attach an interactive TTY and clean up the pod (and temporary snapshot-clone PVC, if created) reliably on exit or signal (`SIGINT`/`SIGTERM`), with `--keep-on-error` opt-in.
- **FR-6**: Capture pre-mount PVC metadata (storage class, volume handle, capacity, checksum/UUID) and display disk layout/partition summary before handing over shell.

**Security & Governance Requirements**
- Block mounting PVCs into namespaces outside an operator's allowed scope.
- Enforce TTL via pod `activeDeadlineSeconds` clamped to the remaining ServiceNow window.
- Prevent cross-VM accidental mounts by verifying PVC ownership (`ownerReferences` / `spec.template.spec.volumes`).

**Resilience & Non-Functional Requirements**
- Handle `ReadWriteOnce` multi-attach timeouts gracefully and report which node currently holds the volume attachment.
- Provide `--cleanup --ticket <CHG>` to remove orphaned forensic pods/clones left behind after network drops.

**Audit & Observability**
- Log `disk_mount_start` and `disk_mount_end` with `ticket`, `user`, `vm`, `pvc`, `snapshot`, `volume_handle`, `mode` (`ro`/`rw`), and `cleanup_status`.

**CLI Sketch**
```bash
oc vm-disk-mount app-vm-01 -n prod-payments \
  --source snapshot:app-vm-01-pre-patch \
  --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci vm-app-01-prod
```

**Out of Scope**
- Live online disk resizing or automated OS repair scripts inside the guest filesystem.

---

### 4.5 `oc vm-snapshot-guard` — Preflighted Snapshot & Rollback Manager

**Problem Statement**: Triggering `VirtualMachineSnapshot` or `VirtualMachineRestore` without validating guest-agent quiesce state, backend snapshot capacity, or running-state requirements can lead to crash-inconsistent backups or failed rollbacks during outages.

**Goal**: Wrap VM snapshot and restore operations in deterministic pre-flight checks, capacity verification, and ticket-linked audit records.

**Functional Requirements**
- **FR-1**: Support subcommands: `preflight`, `create`, `restore`, `verify`, and `list`.
- **FR-2**: Pre-flight checks before `create`: verify `VolumeSnapshotClass` exists for all VM disk StorageClasses, check QEMU guest agent status (warn/block if `--require-quiesce`), check free storage headroom/quota, and inspect unsupported volume types (e.g., `hostDisk`, certain passthroughs).
- **FR-3**: Pre-flight checks before `restore`: verify VM is stopped (or offer graceful stop when `--stop-vm` is passed), confirm snapshot `readyToUse == true` and `indications` are acceptable, and optionally auto-take a safety pre-restore snapshot (`--backup-first`).
- **FR-4**: Watch snapshot/restore completion with clear phase progress, per-volume status, and configurable timeout.
- **FR-5**: Annotate created `VirtualMachineSnapshot`/`VirtualMachineRestore` objects with `sre.ocp/ticket`, `sre.ocp/user`, and `sre.ocp/ci`.

**Security & Governance Requirements**
- `preflight`, `list`, and `verify` are read-only (no `CHG` required).
- `create` and `restore` require an approved `--ticket` + CI match; `restore` additionally requires interactive confirmation displaying the target VM name and snapshot timestamp (unless `--yes` in automation).

**Resilience & Non-Functional Requirements**
- Clear remediation messages for common failure modes (`csi-snapshotter` timeout, guest agent freeze failure, missing StorageProfile snapshot strategy, PVC quota exceeded).
- Idempotent naming support to avoid duplicate snapshots on retry.

**Audit & Observability**
- Emit pre/post JSON record containing `vm_uid`, `snapshot_name`, `snapshot_uid`, `volume_handles`, `quiesced`, `duration_ms`, and `ticket`.

**CLI Sketch**
```bash
oc vm-snapshot-guard restore app-vm-01 -n prod-payments \
  --snapshot pre-upgrade-20261230 \
  --backup-first \
  --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci vm-app-01-prod
```

**Out of Scope**
- Off-cluster backup replication or long-term retention scheduling (handled by OADP/Velero/backup platform).

---

### 4.6 `oc virt-storage-audit` — Orphaned Volume & CDI Scratch Reclaimer

**Problem Statement**: Failed VM imports, aborted live migrations, deleted VMs with retained PVCs, and stale CDI scratch spaces silently consume expensive SAN/ODF/CSI storage across clusters.

**Goal**: Provide a fleet-safe audit tool to classify orphaned OpenShift Virtualization storage objects and perform ticket-gated reclamation.

**Functional Requirements**
- **FR-1**: Discover and classify:
  - Unattached PVCs not referenced by any `VM`, `VMI`, `DataVolume`, or running pod
  - Leftover CDI importer/upload/scratch PVCs and pods past an age threshold (`--min-age`, default `7d`)
  - Orphaned `VolumeSnapshot` / `VolumeSnapshotContent` objects with no matching source VM or policy label
  - Stuck/failed `DataVolume`s and failed migration target volumes
- **FR-2**: Compute reclaimable capacity by StorageClass, namespace, cluster, and age bucket; output as table, CSV, or JSON.
- **FR-3**: Respect explicit protection labels/annotations (e.g., `sre.ocp/retain=true`, backup platform ownership labels).
- **FR-4**: Support `--reclaim` with `--dry-run` defaulted to `true`—never delete objects unless `--execute` and `--ticket` are explicitly supplied.
- **FR-5**: Enforce a configurable blast-radius cap per run (`--max-delete`, default `10`; `--max-gb`, default `500`).

**Security & Governance Requirements**
- Read-only reporting requires no `CHG`.
- Deletion requires approved `--ticket` + cluster CI match + optional grace-period tag check (e.g., tag `pending-delete` 7 days before actual delete via `--stage mark` vs `--stage delete`).

**Resilience & Non-Functional Requirements**
- Tolerate partial RBAC (report namespaces skipped due to permissions instead of aborting).
- Optional secondary check confirming no CSI `VolumeAttachment` exists before deleting a PVC.

**Audit & Observability**
- Emit a manifest of every deleted object (`namespace`, `kind`, `name`, `uid`, `pv_name`, `size_gb`, `storage_class`, `ticket`, `user`) for chargeback/recovery tracking.

**CLI Sketch**
```bash
oc virt-storage-audit --min-age 14d --format table
oc virt-storage-audit --reclaim --stage mark --min-age 14d --max-delete 10 \
  --config ~/.config/oc-sre/r1.conf --ticket CHG0012345 --ci ocp-prod-01 --execute
```

**Out of Scope**
- Deleting PVs whose `ReclaimPolicy` is `Retain` at the underlying SAN/storage-array layer (report only).

---

### 4.7 `oc virt-drain` — Live Migration Preflight & Safe Node Drain

**Problem Statement**: Standard `oc adm drain` is blind to OpenShift Virtualization realities: non-migratable VMs (SR-IOV/GPU/host-device, `Local` PVCs, `runStrategy` conflicts), bandwidth saturation during concurrent migrations, NUMA/hugepages placement starvation on target nodes, and PDB deadlocks.

**Goal**: Make bare-metal hypervisor draining predictable, risk-classified, and phased under a ServiceNow maintenance window.

**Functional Requirements**
- **FR-1**: `preflight <node>` inventories every `VMI` on the node and classifies each as:
  - **Live-migratable** (with estimated memory size / dirty-rate / target-node fit check)
  - **Migratable with constraints** (e.g., anti-affinity, tight CPU/hugepages/RAM headroom across surviving nodes)
  - **Non-migratable** (explaining exact blocker: GPU/VFIO, SR-IOV, `hostDisk`, `ReadWriteOnce` non-shared storage, `evictionStrategy: None`, `LiveMigrate` disabled, etc.)
- **FR-2**: Verify aggregate cluster capacity after removing `<node>` (CPU, RAM, hugepages, SR-IOV VFs, NUMA topology, and VM anti-affinity rules) before starting drain.
- **FR-3**: Execute phased draining with configurable `--concurrency` (default `2`), `--migration-timeout`, `--bandwidth-limit`, and automatic backoff on transient migration failures.
- **FR-4**: Support `--abort` to uncordon and cancel pending (not yet completed) migrations if the cluster degrades or the `CHG` window runs low.
- **FR-5**: Refuse to start a drain batch if estimated remaining drain time exceeds remaining ServiceNow `CHG` window (unless `--override-window-warn` with explicit approval).
- **FR-6**: Provide explicit handling policy for non-migratable VMs (`--on-non-migratable=block|skip|report`; never silently force-evict or power off).

**Security & Governance Requirements**
- `preflight` is read-only (no `CHG` required).
- `drain` (cordon + migration creation + eviction) requires approved `--ticket` + cluster/node CI match.
- Never delete pods with `--force --grace-period=0` by default.

**Resilience & Non-Functional Requirements**
- Re-evaluate surviving node headroom between migration batches (handles dynamic workloads).
- Output a resumable state summary showing migrated, pending, and blocked VMIs.

**Audit & Observability**
- Emit per-batch and per-VM migration metrics (`vmi`, `src_node`, `dst_node`, `duration_ms`, `memory_mb`, `outcome`, `ticket`) to JSON/Splunk.

**CLI Sketch**
```bash
oc virt-drain preflight worker-07
oc virt-drain drain worker-07 --concurrency 2 --on-non-migratable block \
  --config ~/.config/oc-sre/r1.conf --ticket CHG0012345 --ci ocp-prod-01
```

**Out of Scope**
- Automated MCO/OCP upgrade orchestration or node OS patching.

---

### 4.8 `oc bmc` — Out-of-Band BMC / Redfish / IPMI Break-Glass

**Problem Statement**: `oc-breakglass` works when the OpenShift API server is down, but cannot help when an RHCOS hypervisor suffers a kernel hang, NIC wedge, or dead `sshd`—or when a node must be power-cycled/fenced directly. Operators currently rely on shared BMC passwords, bastion web UIs, or ad-hoc `ipmitool` commands without `CHG` gating.

**Goal**: Provide audited, out-of-band Redfish/IPMI access completely independent of both `kube-apiserver` and node `sshd`, pulling credentials dynamically from Vault.

**Functional Requirements**
- **FR-1**: Prefer Redfish HTTPS API natively in Go; support optional IPMI fallback for legacy hardware where Redfish lacks a required operation (e.g., SOL).
- **FR-2**: Read target BMC address, vendor metadata, and credentials from Vault KV v2 (e.g., `secret/data/ocp-bmc/<region>/<node>`) or dynamic Vault BMC secrets engine; never print or export BMC passwords.
- **FR-3**: Support read-only actions: `status` (power, health, LED, active alerts), `sel` (System Event Log tail), `sensors` (thermals/PSU/fans), and `boot-info`.
- **FR-4**: Support gated mutating/interactive actions: `power-on`, `power-off` (graceful vs forced), `power-cycle`, `set-boot-once` (e.g., `Pxe`, `Cd`, `Hdd`), `uid-led`, and `sol` (Serial-Over-LAN).
- **FR-5**: Cross-check BMC target against ServiceNow **bare-metal host CI** (or cluster CI if explicitly configured for emergency fencing).
- **FR-6**: Pre-flight safety warning on `power-off`/`power-cycle`: if the OpenShift API happens to be reachable, list running VMIs on the host and warn/block unless acknowledged (`--skip-api-check` for total control-plane outages).

**Security & Governance Requirements**
- Strict TLS verification for Redfish using configured CA bundle (`--bmc-cacert` from Vault/config); never silently set `InsecureSkipVerify`.
- Destructive power actions (`power-off --force`, `power-cycle`) require typing the exact hostname for confirmation.
- Optional dual-person/peer-approval check hook in ServiceNow for fencing active masters or hypervisors hosting Tier-0 VMs.

**Resilience & Non-Functional Requirements**
- Zero dependency on `kube-apiserver`, `oc`, or node `sshd` (accepts `--node` + `--config` directly).
- Short Redfish/IPMI timeouts (`<= 10s` for status, `<= 15s` for power commands).

**Audit & Observability**
- Emit immutable audit record per action (`bmc_action`, `node`, `bmc_ip`, `ticket`, `user`, `pre_power_state`, `post_power_state`, `outcome`).
- Optional transcript recording for `sol` sessions.

**CLI Sketch**
```bash
oc bmc status worker-07 --config ~/.config/oc-sre/r1.conf
oc bmc power-cycle worker-07 --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci bm-worker-07-r1
```

**Out of Scope**
- Firmware upgrades, BIOS baseline drift remediation, or RAID provisioning (handled by vendor/BareMetal automation).

---

### 4.9 `oc virt-diag` — Outage-Resilient OpenShift Virtualization Diagnostics Collector

**Problem Statement**: Standard `oc adm must-gather` is slow, broad, and fails completely when `kube-apiserver` is degraded. During virt incidents (live migration hangs, SR-IOV drops, QEMU crashes, hugepage exhaustion), SREs need a fast, targeted bundle that works with or without the API server.

**Goal**: Collect a structured, secret-scrubbed OpenShift Virtualization diagnostic bundle via API when healthy, or directly over the Vault SSH CA path when the control plane is down.

**Functional Requirements**
- **FR-1**: Two collection transports:
  - `api` (default when API responds within `3s`): `virt-launcher`/`virt-handler`/`virt-controller`/`virt-api` logs, `VMI`/`VM`/`VMIM` YAML/events, `NodeNetworkState`, SR-IOV CRs, `StorageProfile`, `DataVolume` status, and pod scheduling events.
  - `ssh` (automatic fallback or explicit `--transport ssh`): reuses `oc-breakglass` Vault SSH CA to collect `journalctl` (`kubelet`, `crio`, `openvswitch`, `NetworkManager`), `virsh dominfo`/`dumpxml`, `/var/log/libvirt/qemu/*`, `numactl`/hugepages, `ip`/`bridge`/`ethtool` counters, `dmesg`, and disk/multipath health.
- **FR-2**: Support scoped profiles: `--profile vm` (single VM + its node), `--profile node` (hypervisor + network/storage), `--profile migration` (failed migration pair), `--profile cluster` (control plane).
- **FR-3**: Enforce configurable time window (`--since`, default `2h`) and archive size cap (`--max-size-mb`, default `250`).
- **FR-4**: Run automated secret/PII scrubbing across all collected files (tokens, kubeconfigs, Vault tokens, env secrets, certificates private keys, passwords) before writing the tarball.
- **FR-5**: Generate a `SUMMARY.md` inside the bundle highlighting top detected anomalies (OOMs, QEMU exit codes, migration abort reasons, hugepage exhaustion, NIC link flaps, NTP skew).

**Security & Governance Requirements**
- Strictly read-only commands on both API and SSH transports (allow-listed read-only command set on SSH path).
- When using SSH fallback, enforce the exact same ServiceNow `CHG` gate and ephemeral Ed25519 signing flow as `oc-breakglass`.
- Write bundles with `0600` permissions; never upload automatically without explicit `--upload-dest`.

**Resilience & Non-Functional Requirements**
- Never abort the entire bundle if one collector fails; record collector errors in `manifest.json` and continue.
- Stream/compress outputs cleanly to keep operator RAM/disk usage bounded.

**Audit & Observability**
- Emit `diag_collected` event containing `ticket`, `user`, `profile`, `transport`, `targets`, `bundle_sha256`, and `size_mb`.

**CLI Sketch**
```bash
oc virt-diag --profile migration --vmi prod-payments/app-vm-01 \
  --since 1h --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci ocp-prod-01
```

**Out of Scope**
- Replacing official Red Hat `must-gather` when opening vendor support cases requiring full cluster state.

---

### 4.10 `oc vm-pcap` — TTL-Capped VM & Hypervisor Packet Capture

**Problem Statement**: Diagnosing east-west, Multus/VLAN, OVN-Kubernetes, or SR-IOV packet drops on VMs often results in manual `tcpdump` runs writing huge unrotated `.pcap` files to RHCOS root filesystems and leaving stray capture processes running after troubleshooting ends.

**Goal**: Provide bounded, TTL-capped packet capture streamed directly from the VM tap/bridge/uplink interface to the operator's workstation with zero persistent disk writes on the node.

**Functional Requirements**
- **FR-1**: Resolve the target VM's node and host-side network interface(s) (e.g., `tap*` inside `virt-launcher`, Multus bridge, or uplink/VF) from the API or explicit `--node` + `--interface`.
- **FR-2**: Require strict bounds on every capture: `--duration` (default `60s`, hard cap `15m`, clamped to `CHG` window), `--max-packets`, `--max-mb`, and optional BPF `--filter`.
- **FR-3**: Stream pcap bytes directly over the SSH/exec channel to stdout (`--output -` for live piping to `wireshark`/`tshark`) or a local `0600` file (`--output`). Never buffer captures to node disk.
- **FR-4**: Support `--transport ssh` (reusing `oc-breakglass` Vault SSH CA) for API-down troubleshooting.
- **FR-5**: Guarantee remote capture process termination on TTL expiry, `--max-mb`, `SIGINT`, or connection drop (process group cleanup / `timeout` watchdog).

**Security & Governance Requirements**
- Packet captures can contain sensitive payloads; require approved `--ticket` + VM/cluster CI match and dedicated Vault role/RBAC permission (`virt-net-debug`).
- Support `--snaplen` (default `96` bytes header-only to reduce accidental payload exposure; full payload requires explicit `--snaplen 0` and justification logged).

**Resilience & Non-Functional Requirements**
- Validate BPF filter syntax locally before launching capture.
- Report dropped-packet counts from capture stats in stderr summary when stopping.

**Audit & Observability**
- Emit `pcap_start` and `pcap_end` with `ticket`, `user`, `vm`, `node`, `interface`, `filter`, `snaplen`, `duration_s`, `bytes_captured`, and `packets_dropped`.

**CLI Sketch**
```bash
oc vm-pcap app-vm-01 -n prod-payments \
  --filter "tcp port 443" --duration 120s --snaplen 96 \
  --output ./app-vm-01.pcap \
  --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci vm-app-01-prod
```

**Out of Scope**
- Continuous/always-on traffic mirroring (use dedicated network TAP/SPAN or FlowCollector/NetObserv).

---

### 4.11 `oc nmstate-guard` — Node Network Drift Detection & Safe Rollback

**Problem Statement**: Misconfigured bonds, VLANs, Linux bridges, OVS bridges, or SR-IOV VFs can sever both VM traffic and cluster node connectivity simultaneously. Comparing desired `NodeNetworkConfigurationPolicy` (NNCP) / GitOps specs against live `NodeNetworkState` (NNS) manually across dozens of bare-metal nodes is error-prone.

**Goal**: Provide fast drift detection, blast-radius analysis, and rollback/override safety checks for OpenShift Virtualization host networking.

**Functional Requirements**
- **FR-1**: `diff` compares desired NNCPs (from cluster or local GitOps directory) against live `NodeNetworkState` across selected nodes, surfacing drift on interfaces, bonds, MTUs, VLANs, bridges, routes, DNS, and SR-IOV VF counts.
- **FR-2**: `check-policy <file.yaml>` simulates/validates a candidate NNCP change and warns on risky edits (touching the default-route interface, `br-ex`, OVN uplink, shrinking MTU below jumbo-frame consumers, or detaching active VM bridges).
- **FR-3**: Support `--transport ssh` read-only snapshot (`ip -j addr/link/route`, `ovs-vsctl`, `nmcli`) when a bad network change knocks out `kube-apiserver` connectivity.
- **FR-4**: `rollback` restores the last-known-good recorded `NodeNetworkState` subset (or reverts an NNCP annotation/spec) strictly under a ServiceNow `CHG` gate with interactive diff confirmation.
- **FR-5**: Highlight affected running `VMI`s attached to any interface/network-attachment-definition impacted by a proposed or drifted config.

**Security & Governance Requirements**
- `diff` and `check-policy` are read-only (no `CHG` required).
- `rollback` / emergency override requires approved `--ticket` + cluster/node CI match.
- Annotate emergency overrides with `sre.ocp/ticket` and `sre.ocp/drift-approved-until` so `oc virt-audit` flags expired exceptions once GitOps reconciliation needs to be re-enabled.

**Resilience & Non-Functional Requirements**
- Support JSON output for CI/CD pre-merge checks on GitOps NNCP repositories.

**Audit & Observability**
- Emit `nmstate_rollback` with `ticket`, `user`, `node`, `policy_name`, `diff_hash`, and `outcome`.

**CLI Sketch**
```bash
oc nmstate-guard diff --selector node-role.kubernetes.io/worker
oc nmstate-guard check-policy ./manifests/nncp-bond-update.yaml
oc nmstate-guard rollback worker-03 --config ~/.config/oc-sre/r1.conf \
  --ticket CHG0012345 --ci ocp-prod-01
```

**Out of Scope**
- Replacing `kubernetes-nmstate` operator or ArgoCD as the steady-state network reconciler.

---

### 4.12 `oc etcd-breakglass` — Control-Plane & Etcd Outage Assistant

**Problem Statement**: When `kube-apiserver` is down, SREs must SSH to control-plane nodes using `oc-breakglass` and manually remember `podman exec` / `etcdctl` certificate paths and quorum commands under high outage pressure, risking typo-induced quorum damage.

**Goal**: Provide a guarded, break-glass workflow layered directly on `oc-breakglass`'s Vault SSH CA path for deterministic etcd health verification, backup inspection, and controlled recovery.

**Functional Requirements**
- **FR-1**: Connect to one or all control-plane nodes directly by IP (zero dependency on `kube-apiserver`) using ephemeral in-memory Vault SSH certificates.
- **FR-2**: Read-only `health` command runs across master nodes in parallel and prints a unified table: etcd endpoint health, Raft leader/term, DB size vs quota, alarms (`NOSPACE`, etc.), static pod status (`kube-apiserver`, `etcd`, `kube-controller-manager`), API cert expiry, and node clock skew.
- **FR-3**: `snapshot` triggers a timestamped etcd backup via the platform's supported script/procedure, verifies snapshot integrity (`etcdutl`/`etcdctl snapshot status`), and records its SHA-256 hash.
- **FR-4**: `defrag` / `alarm-disarm` / `restore-guide` enforce strict preconditions (quorum healthy before defrag, sequential one-member-at-a-time execution, explicit backup confirmation before restore).
- **FR-5**: Support master-specific Vault SSH signing role (separate from worker `breakglass-core` role) with tighter LDAP group restriction and shorter default TTL.

**Security & Governance Requirements**
- Every invocation requires an approved `--ticket` + cluster CI match (exception policy configurable for P1/SEV1 emergency ticket types if organization permits).
- Execute only an allow-listed set of curated commands—no arbitrary shell interpolation from user input.
- Destructive recovery commands require exact cluster name confirmation.

**Resilience & Non-Functional Requirements**
- Tolerate 1 or 2 unreachable masters cleanly (critical during degraded quorum scenarios) and report partial status instead of hanging.
- Per-node SSH/command timeout `<= 15s`.

**Audit & Observability**
- Record full structured command invocation + exit code + sanitized output digest linked to `ticket`, `user`, `master_node`, and `cert_serial` in Splunk.

**CLI Sketch**
```bash
oc etcd-breakglass health \
  --masters 10.0.1.10,10.0.1.11,10.0.1.12 \
  --config ~/.config/oc-sre/r1.conf \
  --mount ssh-ocp-master --role breakglass-master \
  --ticket CHG0012345 --ci ocp-prod-01
```

**Out of Scope**
- Unattended/autonomous etcd restore without human SRE decision-making.

---

### 4.13 `oc virt-audit` — Break-Glass Exception Ledger & Expired-Change Reaper

**Problem Statement**: After incidents and maintenance windows, emergency artifacts routinely linger unnoticed: paused ArgoCD apps, `unmanaged` ClusterOperators, cordoned worker nodes, leftover debug/forensic pods, temporary JIT `RoleBindings`, active `sre.ocp/ticket` overrides, and stale snapshots.

**Goal**: Continuously reconcile live cluster exception markers against ServiceNow `CHG` state across all 3 regions and flag anything past its `end_date` or lacking a valid ticket.

**Functional Requirements**
- **FR-1**: Scan one or multiple clusters/regions for OpenShift Virtualization Day 2 exception artifacts:
  - Cordoned / unschedulable nodes and active node taints
  - Temporary `oc jit-elevate` bindings and `oc vm-disk-mount` forensic pods/clones
  - Objects carrying `sre.ocp/ticket` annotations (NMState overrides, paused VMs, retained PVCs, emergency snapshots)
  - Paused GitOps syncs (ArgoCD `spec.syncPolicy.automated == nil` / annotations) and `ClusterVersion` `overrides`
  - Unhealthy/degraded HyperConverged / KubeVirt / CDI / NMState conditions
- **FR-2**: Batch-query ServiceNow via Kong (credentials from Vault KV v2) for all discovered `CHG` numbers and classify each item as `VALID_ACTIVE`, `EXPIRED_WINDOW`, `TICKET_CLOSED`, `TICKET_UNAPPROVED`, or `NO_TICKET`.
- **FR-3**: Output human-readable summary table, CSV, or JSON/SIEM-ready NDJSON for scheduled Splunk ingestion / compliance dashboards.
- **FR-4**: Optional `--reap-safe` mode (strictly opt-in, dry-run by default) to clean up only explicitly tagged, auto-reapable expired artifacts (e.g., expired forensic pods and JIT bindings)—never uncordoning nodes or re-enabling GitOps sync automatically without a human ticketed command.

**Security & Governance Requirements**
- Read-only mode uses least-privilege cluster-view RBAC + read-only Kong ServiceNow credentials.
- `--reap-safe --execute` requires confirmation and emits full deletion audit records.

**Resilience & Non-Functional Requirements**
- Continue scanning remaining clusters if one cluster API or region is temporarily unreachable; mark unreachable clusters explicitly in output.
- Deduplicate and cache ServiceNow ticket lookups per run to minimize Kong/ServiceNow API load.

**Audit & Observability**
- Emit summary counts per cluster/region (`expired_count`, `untagged_count`, `active_count`) suitable for alerting SLOs and monthly audit evidence.

**CLI Sketch**
```bash
oc virt-audit --regions r1,r2,r3 --format table
oc virt-audit --regions r1 --only-expired --format json | jq .
oc virt-audit --reap-safe --dry-run
```

**Out of Scope**
- Replacing SIEM alerting rules or full CSPM/compliance scanning platforms.

---

## 5. Recommended Phased Roadmap

| Phase | Deliverables | Primary Value |
| --- | --- | --- |
| **Phase 1 — Foundation & Critical Gaps** | Extract `pkg/srecommon` from `oc-breakglass`; build **`oc bmc`** and **`oc virt-drain`** | Covers hardware/kernel-hang outages (`oc bmc`) and de-risks routine OCP/RHCOS node maintenance (`oc virt-drain`). |
| **Phase 2 — Guest Access & Governance** | Build **`oc vm-ssh`**, **`oc virt-audit`**, and **`oc etcd-breakglass`** | Extends zero-static-secret model to tenant VMs, closes expired-exception compliance drift, and hardens control-plane outages. |
| **Phase 3 — Recovery & Deep Triage** | Build **`oc virt-diag`**, **`oc vm-console`**, **`oc vm-disk-mount`**, and **`oc vm-snapshot-guard`** | Speeds up MTTR during VM boot failures, storage corruption, and live-migration incidents. |
| **Phase 4 — Least Privilege & Network/Storage Hygiene** | Build **`oc jit-elevate`**, **`oc vm-pcap`**, **`oc nmstate-guard`**, and **`oc virt-storage-audit`** | Eliminates standing admin RBAC, reduces network/storage toil, and reclaims wasted CSI capacity. |

---

## 6. Cross-Cutting Acceptance Criteria

Every plugin shipped under this portfolio should satisfy these baseline checks before production rollout:

- [ ] Fails closed on missing/unapproved ServiceNow `CHG`, CI mismatch, or expired UTC maintenance window (for all gated actions).
- [ ] Clamps session/credential/operation TTLs to the remaining ServiceNow window.
- [ ] Zero secrets/tokens passed via CLI flags, printed to stdout/stderr, or persisted unencrypted on disk.
- [ ] Unit tests pass with race detector (`go test -v -race ./...`) including negative/fail-closed test cases for Kong/ServiceNow and Vault errors.
- [ ] Static cross-compiled binaries verified for target operator OS/arch (`CGO_ENABLED=0`).
- [ ] Audit log format verified end-to-end in Splunk with correlation back to Vault LDAP identity and ServiceNow `CHG`.
- [ ] Read-only / `--dry-run` verified as default behavior for all mutating commands.
