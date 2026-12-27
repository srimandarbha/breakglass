# `oc-vault-ssh`: Requirements & Step-by-Step Implementation Plan (Approach B — 3 Regional Vaults)

## 1. Executive Summary

`oc-vault-ssh` is a standalone Go `oc` CLI plugin that provides audited, break-glass SSH access to OpenShift Virtualization (RHCOS) nodes as the `core` user using:
- **HashiCorp Vault SSH Secrets Engine (CA mode)** across **3 independent regional Vault instances** (Approach B)
- **Vault Web UI LDAP + RSA MFA** for operator authentication (eliminating AAP AppRole `secret_id` rotation jobs)
- **Ephemeral in-memory Ed25519 keys** (never written to disk, Vault, or `ssh-agent`)
- **ServiceNow Change Request (`CHG`) validation via Kong** (credentials stored in Vault KV v2)
- **Go's native SSH client** (`golang.org/x/crypto/ssh`, zero dependency on `/usr/bin/ssh`)

### Selected Architecture: Approach B (3 Independent CAs, Unified Trust Bundle)

- Each of the 3 regional Vault instances (`r1`, `r2`, `r3`) **generates its own SSH User CA internally** (`generate_signing_key=true key_type=ed25519`). **No CA private key ever leaves its Vault instance.**
- All **3 User CA public keys** (3 lines) are combined into a single `/etc/ssh/trusted-user-ca-keys.pem` file deployed via **one identical `MachineConfig`** across every cluster in all 3 regions.
- All 3 Vaults store the same read-only ServiceNow/Kong credentials at `secret/data/ocp-breakglass/kong` (keeping regional Kong URLs if endpoints differ per region).

| Property | Approach B Result |
| --- | --- |
| Identical `MachineConfig` across all 3 regions? | **Yes** (3 public key lines in `trusted-user-ca-keys.pem`) |
| CA private key ever exported or handled outside Vault? | **No** (stays strictly inside each regional Vault) |
| Cross-region DR signing (if one Vault is down)? | **Yes** (operator switches `--config` to another region's Vault) |
| Single-region compromise containment | Remove only that region's 1 public key line via `MachineConfig` and revoke its LDAP policy |
| Post-login AAP key-rotation job? | **Eliminated** |
| Shared AppRole bootstrap password? | **Eliminated** (operators use personal LDAP + RSA MFA via Vault Web UI) |

---

## 2. Architecture & End-to-End Flow

### Multi-Region Component Diagram

```mermaid
flowchart LR
    OP["Operator / Jump Box\n(oc-vault-ssh + --config r1|r2|r3.conf)"]
    UI["Vault Web UI\n(LDAP + RSA MFA)"]
    V1["Vault Region 1\n(User CA 1 + KV v2)"]
    V2["Vault Region 2\n(User CA 2 + KV v2)"]
    V3["Vault Region 3\n(User CA 3 + KV v2)"]
    KONG["Kong API Gateway"]
    SNOW["ServiceNow\n(change_request)"]
    K8S["OpenShift API\n(Optional lookup)"]
    NODE["RHCOS Node :22\n(trusted-user-ca-keys.pem:\nCA1 + CA2 + CA3 pubkeys)"]
    SIEM["Splunk / SIEM\n(sshd VERBOSE + Vault Audit)"]

    OP -->|"1. Browser login -> copy token"| UI
    UI --> V1
    OP -->|"2. Hidden token prompt\n3. Read Kong creds\n4. Sign ephemeral pubkey"| V1
    OP -.->|"DR failover (--config r2.conf)"| V2
    OP -.->|"DR failover (--config r3.conf)"| V3
    OP -->|"CHG validation (REST)"| KONG
    KONG --> SNOW
    OP -.->|"Optional NodeInternalIP\n(3s timeout; skipped for IP)"| K8S
    OP -->|"SSH cert + RAM privkey proof"| NODE
    NODE -->|"Logs cert_serial, key_id, src_ip"| SIEM
    V1 -->|"Audit log: LDAP user + cert_serial"| SIEM
```

### Runtime Execution Sequence

```mermaid
sequenceDiagram
    participant Op as Operator
    participant UI as Vault Web UI (LDAP + RSA MFA)
    participant CLI as oc-vault-ssh
    participant V as Regional Vault (r1 / r2 / r3)
    participant K as Kong / ServiceNow
    participant API as OpenShift API
    participant N as RHCOS Node (sshd)

    Op->>UI: Log in (LDAP + RSA MFA) & copy short-lived token
    Op->>CLI: oc breakglass <node-or-ip> --config ~/.config/oc-vault-ssh/r1.conf --ticket CHG... --ci <cluster>
    Note over CLI: Load vault_addr / vault_namespace / vault_cacert<br/>from env vars or --config file
    CLI->>Op: Prompt hidden Vault token (if VAULT_TOKEN / ~/.vault-token / AppRole unset)
    Op-->>CLI: Paste token (never echoed, never in shell history)

    alt --ticket provided
        CLI->>V: Read secret/data/ocp-breakglass/kong
        V-->>CLI: url, api_key, bearer_token
        CLI->>K: GET /api/now/table/change_request?number=CHG...
        K-->>CLI: number, state, approval, cmdb_ci, start_date, end_date
        Note over CLI: Fail closed if unapproved, CI mismatch,<br/>or now outside [start_date, end_date].<br/>Clamp --ttl to remaining window.
    end

    alt --node is a hostname (not an IP)
        CLI->>API: Get Node (3s timeout)
        API-->>CLI: NodeInternalIP (or fallback to raw hostname)
    end

    Note over CLI: Generate Ed25519 key pair strictly in RAM
    CLI->>V: POST ssh-ocp-core/sign/breakglass-core (pubkey, ttl, key_id)
    V-->>CLI: Signed SSH User Certificate (short TTL)

    opt --host-ca-mount set
        CLI->>V: GET ssh-ocp-host/config/ca
        V-->>CLI: Host CA public key
    end

    CLI->>N: TCP :22 + SSH handshake (cert + proof of RAM privkey)
    Note over N: Verify cert locally against 3 CA pubkeys in<br/>/etc/ssh/trusted-user-ca-keys.pem<br/>(no callback to Vault or API server)
    N-->>Op: Interactive shell (PTY)
    Note over CLI,N: Session ends -> RAM key pair discarded.<br/>No node change, no AAP job, no MCP rollout.
```

---

## 3. Requirements

### 3.1 Functional Requirements

| ID | Requirement | Status / Implementation |
| --- | --- | --- |
| FR-1 | Load Vault connection settings (`vault_addr`, `vault_namespace`, `vault_cacert`) from env vars (priority) or `--config` file (default `~/.config/oc-vault-ssh/config`). | Implemented (`loadConfigFile`, `applyVaultConfigFromFile` in `main.go`) |
| FR-2 | Accept Vault auth in order: `VAULT_TOKEN` env var → `~/.vault-token` → AppRole env vars (`VAULT_ROLE_ID`/`VAULT_SECRET_ID`) → hidden interactive prompt (`term.ReadPassword`). No `--token` CLI flag. | Implemented (`ensureVaultToken` in `main.go`) |
| FR-3 | Support **Vault Web UI LDAP + RSA MFA** as the primary human auth flow across all 3 regional Vaults. | Operational / Vault config (Login MFA required — confirm no Path/Step-up MFA) |
| FR-4 | Fetch Kong URL and service account credentials (`api_key`, `bearer_token`) from Vault KV v2 (`secret/data/ocp-breakglass/kong`; also supports KV v1). | Implemented (`fetchKongConfigFromVault` in `main.go`) |
| FR-5 | When `--ticket` is provided, validate CHG via Kong/ServiceNow (`approval == approved`, optional `--ci` match, UTC `now ∈ [start_date, end_date]`) and fail closed before key generation. | Implemented (`validateChangeWithSnow` in `main.go`) |
| FR-6 | Cap requested `--ttl` to the remaining ServiceNow window (truncated to whole seconds); fail if expired or `< 1s` remains. | Implemented (`capTTLToWindow` in `main.go`) |
| FR-7 | Resolve node hostname to `NodeInternalIP` via kubeconfig (`3s` timeout); skip API lookup for direct IPs; fall back to raw hostname if API is unreachable. | Implemented (`resolveTarget` in `main.go`) |
| FR-8 | Generate a fresh Ed25519 key pair strictly in RAM; never persist private keys to disk, Vault, or `ssh-agent`. | Implemented (`ed25519.GenerateKey` in `main.go`) |
| FR-9 | Sign only the ephemeral public key via `ssh-ocp-core/sign/breakglass-core`, embedding `key_id` (`ticket=<CHG>;user=<USER>;node=<NODE>`), `valid_principals`, and capped `ttl`. | Implemented (`signKeyWithVault` in `main.go`) |
| FR-10 | Enforce strict SSH host verification via `--host-ca-file`, live Vault Host CA (`<host-ca-mount>/config/ca`), or `--known-hosts` (`~/.ssh/known_hosts`). | Implemented (`buildHostKeyCallback` in `main.go`) |
| FR-11 | Native Go SSH session (`golang.org/x/crypto/ssh`) with PTY, raw mode, `SIGWINCH` forwarding, and clean `SIGINT`/`SIGTERM` handling. Zero dependency on `/usr/bin/ssh`. | Implemented (`runNativeSSH` in `main.go`) |
| FR-12 | Deploy **all 3 regional User CA public keys** (3 lines) into `/etc/ssh/trusted-user-ca-keys.pem` and enable `LogLevel VERBOSE` via `MachineConfig`. | `manifests/ssh-vault-ca-mc.yaml` |

### 3.2 Non-Functional & Security Requirements

| ID | Requirement |
| --- | --- |
| NFR-1 | **Zero CA private key export:** Every regional Vault generates its own Ed25519 CA internally; private keys never leave Vault. |
| NFR-2 | **Zero node-side agents or rotation jobs:** No Vault binary, sidecar, Ansible rotation playbook, or `authorized_keys` mutation per login. |
| NFR-3 | **Least-privilege Vault policy:** Grants only `update` on `ssh-ocp-core/sign/breakglass-core`, `read` on `secret/data/ocp-breakglass/kong`, and optional `read` on `ssh-ocp-host/config/ca`. |
| NFR-4 | **Locked jump-box source CIDR:** Do **not** include `source-address` in `allowed_critical_options` if Vault must enforce `default_critical_options.source-address` (prevents client override to `0.0.0.0/0`). |
| NFR-5 | **Tamper-proof audit correlation:** Correlate `sshd` `cert_serial` with **Vault audit logs** (authenticated LDAP user), since `key_id` is client-supplied when `allow_user_key_ids: true`. |
| NFR-6 | **Short-lived credentials:** Vault token TTL `5m`–`15m`; SSH cert TTL default `10m` (`max_ttl: 30m`), clamped to ServiceNow `end_date`. |
| NFR-7 | **Static binary portability & verification:** `CGO_ENABLED=0 -ldflags="-s -w"` builds for Linux `amd64`/`arm64`; `go test -v -race ./...` passes. |
| NFR-8 | **Zero secrets in Git:** No CA private keys, Vault tokens, or Kong API keys committed to version control. |

### 3.3 Team Ownership Matrix

| Team | Responsibility |
| --- | --- |
| **HashiCorp Vault Team** | Configure SSH User CA (`ssh-ocp-core`), signing role, KV v2 Kong secret, policy, and LDAP group mapping on **all 3 regional Vaults**; optionally configure Host CA (`ssh-ocp-host`); confirm Login MFA vs. Path MFA. |
| **Kong / ServiceNow Team** | Provide read-only `change_request` API route and shared service account credentials; confirm UTC timestamps and whether CIs live in `cmdb_ci` or `task_ci`. |
| **OpenShift / GitOps Team** | Combine the 3 regional CA public keys into `manifests/ssh-vault-ca-mc.yaml`, audit `sshd_config.d/` ordering, plan VM drain windows, and roll out to all applicable MCPs (`master`, `worker`, custom pools). |
| **Platform / Jump-Box Team** | Build/install `oc-vault-ssh`, distribute regional config files (`r1.conf`, `r2.conf`, `r3.conf`), validate connectivity to Vault/Kong/nodes. |
| **Security / SIEM Team** | Ingest RHCOS `sshd` logs **and** Vault audit logs from all 3 regions; configure Splunk extraction, correlation, and alerting. |

---

## 4. Network & Firewall Requirements

| Source | Destination | Port / Protocol | Purpose |
| --- | --- | --- | --- |
| Operator Browser | Regional Vault Web UI (r1/r2/r3) | `8200/TCP` or `443/TCP` (HTTPS) | LDAP + RSA MFA login & copy token |
| Jump Box (`oc-vault-ssh`) | Regional Vault API (r1/r2/r3) | `8200/TCP` or `443/TCP` (HTTPS) | Read Kong creds, sign ephemeral pubkey, optional Host CA read |
| Jump Box (`oc-vault-ssh`) | Kong API Gateway | `443/TCP` (HTTPS) | ServiceNow `change_request` validation |
| Kong API Gateway | ServiceNow | `443/TCP` (HTTPS) | Upstream Table API call |
| Jump Box (`oc-vault-ssh`) | DNS Servers | `53/UDP,TCP` | Resolve Vault, Kong, and node hostnames |
| Jump Box (`oc-vault-ssh`) | OpenShift API Server *(optional)* | `6443/TCP` (HTTPS) | Hostname-to-`NodeInternalIP` lookup (skipped for direct IP) |
| Jump Box (`oc-vault-ssh`) | RHCOS Nodes | `22/TCP` (SSH) | Break-glass SSH session |
| RHCOS Nodes | Vault / Kong / ServiceNow | **None required** | `sshd` verifies certificates strictly offline |

---

## 5. Exact Changes on OpenShift Nodes

Only **two static files** go onto each node via `MachineConfig` (`99-master-ssh-vault-ca`, `99-worker-ssh-vault-ca`, plus any custom pools such as `infra` / `cnv` / `worker-virt`):

| File Path | Mode | Content |
| --- | --- | --- |
| `/etc/ssh/trusted-user-ca-keys.pem` | `0644` | All **3 regional Vault User CA public keys** (one per line) |
| `/etc/ssh/sshd_config.d/50-vault-ca.conf` | `0644` | `TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys.pem`, `PubkeyAuthentication yes`, `LogLevel VERBOSE` |

- **Reboot impact:** Once per `MachineConfigPool` during initial rollout (or if adding/removing a regional CA public key later).
- **Per-login impact:** **Zero** file changes, **zero** `MachineConfig` updates, **zero** reboots, **zero** AAP jobs.

---

## 6. Step-by-Step Implementation Plan (Approach B)

### Phase 1: Configure All 3 Regional Vault Instances (Repeat on `r1`, `r2`, `r3`)

> **Important:** Run these commands against **each** regional Vault separately (`VAULT_ADDR=https://vault-r1...`, then `r2`, then `r3`). Do **not** copy a CA private key between Vaults.

1. **Enable the SSH User CA engine and generate a unique Ed25519 CA inside each Vault:**
   ```bash
   vault secrets enable -path=ssh-ocp-core ssh
   vault write ssh-ocp-core/config/ca generate_signing_key=true key_type=ed25519
   ```

2. **Export each region's User CA public key to a distinct file:**
   ```bash
   # Run for r1, r2, and r3 respectively:
   vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r1.pem
   vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r2.pem
   vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r3.pem
   ```

3. **Create the hardened `breakglass-core` signing role on each Vault:**
   ```bash
   vault write ssh-ocp-core/roles/breakglass-core -<<'EOF'
   {
     "key_type": "ca",
     "algorithm_signer": "ed25519",
     "allow_user_certificates": true,
     "allow_user_key_ids": true,
     "allowed_users": "core",
     "default_user": "core",
     "ttl": "10m",
     "max_ttl": "30m",
     "default_critical_options": {
       "source-address": "10.200.0.0/24"
     },
     "allowed_extensions": "permit-pty",
     "default_extensions": {
       "permit-pty": ""
     }
   }
   EOF
   ```
   > - Replace `10.200.0.0/24` with that region's jump-box subnet CIDR (or comma-separated CIDRs if operators may fail over from another region's jump box).
   > - **`source-address` is intentionally omitted from `allowed_critical_options`** so clients cannot override it with `--source-address 0.0.0.0/0`. *(Do not pass `--source-address` on the CLI with this locked role; if operators need to pass it explicitly, re-add `allowed_critical_options` only with compensating firewall controls.)*
   > - `allow_user_key_ids: true` is required so `oc-vault-ssh` can embed `ticket=...;user=...;node=...`.

4. **Store the shared ServiceNow/Kong credentials in KV v2 on all 3 Vaults:**
   ```bash
   vault kv put secret/ocp-breakglass/kong \
     url="https://kong.internal.example.com/servicenow" \
     api_key="<shared-kong-api-key>" \
     bearer_token="<optional-shared-bearer-token>"
   ```
   > If each region uses a different Kong endpoint URL, set the region-specific `url` with the shared `api_key` / `bearer_token`. Record a rotation checklist covering **all 3 Vaults** when rotating Kong credentials.

5. **Create the least-privilege policy on all 3 Vaults:**
   ```bash
   vault policy write oc-vault-ssh-breakglass -<<'EOF'
   path "ssh-ocp-core/sign/breakglass-core" {
     capabilities = ["update"]
   }

   path "secret/data/ocp-breakglass/kong" {
     capabilities = ["read"]
   }

   # Required only if using --host-ca-mount
   path "ssh-ocp-host/config/ca" {
     capabilities = ["read"]
   }
   EOF
   ```

6. **Map the break-glass LDAP group to the policy (RSA MFA enforced at Web UI login):**
   ```bash
   # Example LDAP group mapping (confirm exact auth mount path with Vault team)
   vault write auth/ldap/groups/<ocp-breakglass-ldap-group> \
     policies="oc-vault-ssh-breakglass"
   ```
   **Verify with the Vault team:**
   - RSA MFA is enforced as **Login MFA** (during Web UI login), **not** as Path/Step-up MFA on `ssh-ocp-core/sign/*` or `secret/data/ocp-breakglass/kong` (because `main.go` does not send `X-Vault-MFA`).
   - Token TTL on the LDAP auth mount/role is short (recommended `5m`–`15m`).
   - Vault **audit device** is enabled on all 3 regions and forwarded to Splunk.

   *(AppRole is **not** required for human operators using Web UI LDAP + RSA MFA. Configure AppRole only if a separate non-interactive automation pipeline requires it.)*

7. **(Optional) Configure Host CA (`ssh-ocp-host`) if NOT using `~/.ssh/known_hosts`:**
   ```bash
   vault secrets enable -path=ssh-ocp-host ssh
   vault write ssh-ocp-host/config/ca generate_signing_key=true key_type=ed25519

   vault write ssh-ocp-host/roles/ocp-node-host -<<'EOF'
   {
     "key_type": "ca",
     "algorithm_signer": "ed25519",
     "allow_host_certificates": true,
     "ttl": "8760h",
     "allowed_domains": "ocp.example.com",
     "allow_subdomains": true,
     "allow_bare_domains": true
   }
   EOF
   ```
   - For each node, sign its `/etc/ssh/ssh_host_ed25519_key.pub` via `ssh-ocp-host/sign/ocp-node-host` **with both FQDN and `NodeInternalIP` in `valid_principals`** (if you dial by IP during outages), deploy the resulting `-cert.pub` via `MachineConfig` or node provisioning, and add `HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub` to `sshd_config.d/50-vault-ca.conf`.
   - If you skip Host CA enrollment, omit `--host-ca-mount` / `--host-ca-file` and use `--known-hosts`.
   - Remember: with 3 independent Host CAs, operators passing `--host-ca-mount ssh-ocp-host` must point `--config` at the Vault that signed **that** node's host certificate (or use a single `--host-ca-file` / `known_hosts` bundle).

---

### Phase 2: Combine the 3 Public Keys Into One Unified Trust Bundle

1. **Concatenate the 3 exported User CA public keys (verify 3 lines, no blank junk):**
   ```bash
   cat trusted-user-ca-r1.pem trusted-user-ca-r2.pem trusted-user-ca-r3.pem > trusted-user-ca-keys.pem
   wc -l trusted-user-ca-keys.pem   # Expect: 3
   ssh-keygen -lf trusted-user-ca-keys.pem
   ```
   > **Record which fingerprint belongs to which region** (`r1`, `r2`, `r3`) for Splunk alerting and future single-region revocation.

2. **Base64-encode the combined bundle (portable across Linux and macOS):**
   ```bash
   # Linux (GNU coreutils):
   printf 'data:text/plain;charset=utf-8;base64,%s\n' "$(base64 -w0 trusted-user-ca-keys.pem)"
   # macOS:
   printf 'data:text/plain;charset=utf-8;base64,%s\n' "$(base64 < trusted-user-ca-keys.pem | tr -d '\n')"
   ```

3. **Embed the output in `manifests/ssh-vault-ca-mc.yaml`:**
   Replace `data:,REPLACE_WITH_VAULT_CA_PUBLIC_KEY%0A` in both `99-master-ssh-vault-ca` and `99-worker-ssh-vault-ca` (and copy a manifest for any custom MCPs such as `infra` or `worker-virt`).

---

### Phase 3: Verify Kong & ServiceNow Endpoint

1. **Confirm with ServiceNow team:**
   - Whether target clusters live in `cmdb_ci` (primary CI field) or `task_ci` (Affected CIs).
   - That `start_date.value` and `end_date.value` are always returned in **UTC**.
   - Exact `cmdb_ci.display_value` strings per cluster.

2. **Verify response shape from a jump box:**
   ```bash
   curl -sS \
     -H "Accept: application/json" \
     -H "apikey: <shared-kong-api-key>" \
     "https://kong.internal.example.com/servicenow/api/now/table/change_request?sysparm_query=number=CHG0012345&sysparm_display_value=all&sysparm_fields=number,state,approval,cmdb_ci,start_date,end_date&sysparm_limit=1"
   ```

---

### Phase 4: Build, Test & Distribute `oc-vault-ssh`

1. **Run unit tests with race detector:**
   ```bash
   go test -v -race ./...
   ```

2. **Build static binaries (`CGO_ENABLED=0`):**
   ```bash
   make build-linux-amd64
   make build-linux-arm64
   ```

3. **Install onto jump boxes:**
   ```bash
   sudo make install   # installs to /usr/local/bin/oc-breakglass (ensure /usr/local/bin is in PATH)
   oc plugin list
   oc breakglass --version
   ```

4. **Create the 3 regional config files on each jump box:**
   ```bash
   mkdir -p ~/.config/oc-vault-ssh
   chmod 700 ~/.config/oc-vault-ssh

   cat > ~/.config/oc-vault-ssh/r1.conf <<'EOF'
   vault_addr=https://vault-r1.internal.example.com:8200
   # Optional:
   # vault_namespace=admin/ocp
   # vault_cacert=/etc/ssl/certs/vault-ca.pem
   EOF

   cat > ~/.config/oc-vault-ssh/r2.conf <<'EOF'
   vault_addr=https://vault-r2.internal.example.com:8200
   EOF

   cat > ~/.config/oc-vault-ssh/r3.conf <<'EOF'
   vault_addr=https://vault-r3.internal.example.com:8200
   EOF
   chmod 600 ~/.config/oc-vault-ssh/*.conf
   ```
   *(Do **not** store `vault_token` in these files.)*

---

### Phase 5: Safe OpenShift `MachineConfig` Rollout (Per Cluster)

1. **Pre-check existing `sshd_config.d/` ordering (first-match-wins!):**
   ```bash
   oc debug node/<node-name> -- chroot /host sh -c 'ls -la /etc/ssh/sshd_config.d/ && sshd -T | grep -E "trustedusercakeys|pubkeyauthentication|loglevel"'
   ```
   > If an earlier file (e.g. `00-*` or `10-*`) or `/etc/ssh/sshd_config` already sets `LogLevel INFO` or `TrustedUserCAKeys`, `50-vault-ca.conf` will be silently ignored unless renamed earlier (e.g. `05-vault-ca.conf`) or coordinated with the existing config.

2. **Check custom `MachineConfigPool`s & OpenShift Virtualization VM drain plan:**
   ```bash
   oc get mcp
   ```
   - List any pools beyond `master`/`worker` (e.g., `infra`, `cnv`, `worker-virt`).
   - Confirm live-migration policy, `maxUnavailable`, and maintenance windows before rebooting worker nodes hosting VMs.

3. **Pause target `MachineConfigPool`s:**
   ```bash
   oc patch mcp master --type=merge -p '{"spec":{"paused":true}}'
   oc patch mcp worker --type=merge -p '{"spec":{"paused":true}}'
   ```

4. **Apply `manifests/ssh-vault-ca-mc.yaml` via GitOps and verify:**
   ```bash
   oc get mc 99-master-ssh-vault-ca 99-worker-ssh-vault-ca
   oc get mcp
   ```

5. **Unpause one pool at a time and wait until `Updated`:**
   ```bash
   oc patch mcp worker --type=merge -p '{"spec":{"paused":false}}'
   oc wait --for=condition=Updated mcp/worker --timeout=60m

   oc patch mcp master --type=merge -p '{"spec":{"paused":false}}'
   oc wait --for=condition=Updated mcp/master --timeout=60m
   ```

6. **Verify active `sshd` config and all 3 CA keys on a node:**
   ```bash
   oc debug node/<node-name> -- chroot /host sh -c 'sshd -T | grep -E "trustedusercakeys|loglevel" && wc -l /etc/ssh/trusted-user-ca-keys.pem'
   ```
   Expected: `trustedusercakeys /etc/ssh/trusted-user-ca-keys.pem`, `loglevel verbose`, and `3` lines.

---

### Phase 6: Operator Workflow & CLI Reference

#### Standard Login (Vault Web UI LDAP + RSA MFA)

1. Open the target region's **Vault Web UI** (`r1`, `r2`, or `r3`), authenticate with **LDAP + RSA MFA**, and copy your short-lived token.
2. Run `oc breakglass` on the jump box — **leave `VAULT_TOKEN` unset so the binary prompts silently** (never saved in shell history):
   ```bash
   # Make sure no stale token from another region is in env or ~/.vault-token
   unset VAULT_TOKEN

   oc breakglass worker-0.ocp-r1.example.com \
     --config ~/.config/oc-vault-ssh/r1.conf \
     --ticket CHG0012345 \
     --ci ocp-r1-prod
   ```
   When prompted: `Enter Vault token (input hidden): ` → paste the copied token and press Enter.

3. **Outage mode (Kubernetes API server down):** pass the node's IP directly:
   ```bash
   oc breakglass 10.100.12.34 \
     --config ~/.config/oc-vault-ssh/r1.conf \
     --ticket CHG0012345 \
     --ci ocp-r1-prod \
     --known-hosts ~/.ssh/known_hosts
   ```

4. **DR failover (Region 1 Vault unreachable):** switch `--config` to `r2.conf`, log in to Region 2 Vault Web UI, and paste the Region 2 token.

> **Multi-region token gotcha:** `~/.vault-token` is a single global file without a Vault URL tag. If you previously used `vault login` against Region 1, running `--config r2.conf` will send that Region 1 token to Region 2 and fail with `403`. Remove `~/.vault-token` or avoid creating it when working across multiple Vault instances.

#### CLI Flags & Precedence

- **Vault address/TLS/namespace precedence:** Env vars (`VAULT_ADDR`, `VAULT_NAMESPACE`, `VAULT_CACERT`) > `--config` file (default `~/.config/oc-vault-ssh/config`).
- **Vault token precedence:** `VAULT_TOKEN` env var > `~/.vault-token` > `VAULT_ROLE_ID` + `VAULT_SECRET_ID` > hidden interactive prompt.
- **Flags:** `--node` (or positional arg 0), `--config`, `--mount` (`ssh-ocp-core`), `--role` (`breakglass-core`), `--principal` (`core`), `--ttl` (`10m`), `--source-address`, `--kubeconfig`, `--ticket`, `--ci`, `--kong-secret-path` (`secret/data/ocp-breakglass/kong`), `--host-ca-mount`, `--host-ca-file`, `--known-hosts`, `--version`.

---

### Phase 7: Splunk Audit Logging, Correlation & Alerting

#### `sshd` Extraction Query (Fixed for Optional `--ticket`)

```spl
index=openshift sourcetype=linux_secure process=sshd "Accepted publickey" "ED25519-CERT"
| rex "for (?<remote_user>\S+) from (?<src_ip>\S+) port (?<src_port>\d+)"
| rex "ID (?:ticket=(?<snow_ticket>[^;]+);)?user=(?<operator_claimed>[^;]+);node=(?<target_node>\S+)"
| rex "\(serial (?<cert_serial>\d+)\)\s+CA\s+(?<ca_type>\S+)\s+(?<ca_fingerprint>\S+)"
| eval vault_region=case(
    ca_fingerprint="<R1_CA_FINGERPRINT>", "r1",
    ca_fingerprint="<R2_CA_FINGERPRINT>", "r2",
    ca_fingerprint="<R3_CA_FINGERPRINT>", "r3",
    true(), "unknown"
  )
| table _time host target_node remote_user vault_region operator_claimed snow_ticket src_ip cert_serial ca_fingerprint
| sort - _time
```

#### Required Correlation & Alerts
- **Correlate `cert_serial` with Vault audit logs** from all 3 regions to obtain the verified **LDAP entity/username** (do not rely solely on client-supplied `operator_claimed`).
- Alert on **every** accepted `ED25519-CERT` login.
- Alert if `snow_ticket` is null/missing (indicates run without `--ticket`).
- Alert if `vault_region` is `unknown` or does not match the cluster's expected primary region (indicates DR failover or cross-region access).
- Alert if `src_ip` is outside authorized jump-box CIDRs.

---

## 8. Acceptance Test Plan

| Test Case | Action | Expected Result |
| --- | --- | --- |
| T1: Web UI MFA login (`r1`) | Authenticate in `r1` Vault Web UI (LDAP + RSA MFA), run `oc breakglass` with `--config r1.conf` and paste token at hidden prompt | Confirms Login MFA works without `X-Vault-MFA`; opens `core` shell |
| T2: Unapproved CHG | Use CHG with `approval != approved` | Fails closed **before** keygen or Vault signing |
| T3: CI mismatch | Pass wrong `--ci` | Fails closed with `CI mismatch` |
| T4: Window bounds | Test before `start_date` and after `end_date` | Fails closed in both cases |
| T5: TTL clamping | Request `--ttl 30m` with ~2m remaining | Logs `Capping requested TTL ...` and signs capped TTL |
| T6: API server outage | Pass direct node IP with invalid `KUBECONFIG` | Skips API lookup and connects to `:22` |
| T7: Cross-region DR signing | Connect to an `r1` node using `--config r2.conf` and an `r2` Vault token | Succeeds (proves unified 3-CA bundle works) |
| T8: `source-address` lock | Pass `--source-address 0.0.0.0/0` against locked role | Rejected by Vault (cannot override `default_critical_options`) |
| T9: Host verification | Pass bad `--host-ca-file` or missing `known_hosts` | Fails closed |
| T10: Node state check | Inspect node after login & exit | No `authorized_keys` change, no MCP rollout, no AAP job |
| T11: Splunk correlation | Run query with and without `--ticket` | Extracts `operator_claimed`, `target_node`, `vault_region`, `cert_serial`; correlates to Vault LDAP user |
| T12: Virtualization drain | Unpause `worker` MCP in test cluster | VMs migrate/recover cleanly per cluster policy |

---

## 9. Operations, Single-Region Revocation & Rollback

### Certificate TTL vs. Active Session
- The ephemeral RAM key pair disappears when `oc-vault-ssh` exits.
- OpenSSH validates certificate expiry **at login time only** — revoking a Vault policy or letting a TTL expire stops **new** logins, but **does not terminate already-open SSH sessions** (kill the `sshd` session on the node for immediate disconnect).

### Rotating or Revoking ONE Regional Vault CA (Approach B Advantage)
1. **Immediate stop (no reboot):** Remove the `oc-vault-ssh-breakglass` policy / LDAP group mapping on the compromised/retired regional Vault (and revoke active tokens on that Vault).
2. **Cluster cleanup:** Delete only that region's 1 public key line from `/etc/ssh/trusted-user-ca-keys.pem` in `manifests/ssh-vault-ca-mc.yaml` and roll out via paused pools. The other 2 regions keep working uninterrupted.
3. **If rotating (not retiring):** Generate a new CA in that region, append the new public key line first (4 lines briefly), roll out MC, switch signing, then remove the old line in a follow-up MC rollout.

### Rotating Shared Kong / ServiceNow Credentials
- Update `secret/ocp-breakglass/kong` on **all 3 regional Vaults** (`r1`, `r2`, `r3`) before revoking the old `api_key` / `bearer_token` in Kong/ServiceNow.

### Full Rollback
- **Kill-switch (no reboot):** Remove the LDAP group → `oc-vault-ssh-breakglass` mapping (and revoke tokens) on all 3 Vaults; kill any active break-glass `sshd` sessions on nodes if urgent.
- **Node removal:** Pause `master`/`worker` (and custom) MCPs, delete the `99-*-ssh-vault-ca` `MachineConfig` objects via GitOps, then unpause one pool at a time.

---

## 10. Known Code Caveats & Recommended Follow-Up Hardening

These reflect the **current** `main.go` implementation and should be tracked as explicit acceptance decisions or follow-up PRs:

1. **`--ticket` and `--ci` are optional in `main.go`:** Omitting `--ticket` skips Kong/ServiceNow checks entirely. Consider making `--ticket` and `--ci` mandatory (or enforcing via a wrapper script) if compliance requires hard gating.
2. **CHG `state` is not checked:** A `Closed`, `Canceled`, or `On Hold` ticket with `approval=approved` and a future `end_date` would currently pass. Add an explicit allowed-state check if needed.
3. **ServiceNow encoded query character `^`:** `validateChangeWithSnow` URL-encodes `--ticket`, but ServiceNow decodes `^` inside `sysparm_query`. Validate `--ticket` strictly against `^CHG\d+$`.
4. **CHG-to-cluster binding:** `--ci` is compared against the ticket's `cmdb_ci`, not against the actual target cluster/node being dialed. Separate Vault LDAP groups / policies (or a cluster-to-CI lookup map) prevent cross-cluster ticket reuse.
5. **Global `~/.vault-token` file:** Does not record which regional Vault issued it (see Phase 6 gotcha).
6. **SSH port is hardcoded to `22`:** `runNativeSSH` connects to `net.JoinHostPort(targetHost, "22")`.
7. **Host CA node enrollment is separate:** `manifests/ssh-vault-ca-mc.yaml` only configures **User CA** trust.
