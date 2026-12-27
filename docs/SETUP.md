# `oc-vault-ssh` Setup & Operations Guide (Approach B — 3 Regional Vaults)

`oc-vault-ssh` is a native Go `oc` CLI plugin for break-glass SSH access to OpenShift Virtualization (RHCOS) nodes using ephemeral in-memory Ed25519 keys signed by **3 independent regional HashiCorp Vault SSH User CAs**, authenticated via **Vault Web UI LDAP + RSA MFA**, and gated by an approved ServiceNow Change Request via Kong.

For full requirements, security review details, and acceptance tests, see [REQUIREMENTS_AND_IMPLEMENTATION.md](REQUIREMENTS_AND_IMPLEMENTATION.md).

---

## 1. Configure All 3 Regional Vaults (`r1`, `r2`, `r3`)

Run steps 1–5 against **each** regional Vault separately (`VAULT_ADDR=https://vault-r1...`, then `r2`, then `r3`). Each Vault generates its own CA private key internally — **do not export or copy CA private keys between regions**.

### Step 1: Enable User CA & export each region's public key

```bash
vault secrets enable -path=ssh-ocp-core ssh
vault write ssh-ocp-core/config/ca generate_signing_key=true key_type=ed25519

# Save each region's public key separately:
vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r1.pem  # on r1
vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r2.pem  # on r2
vault read -field=public_key ssh-ocp-core/config/ca > trusted-user-ca-r3.pem  # on r3
```

### Step 2: Create the hardened `breakglass-core` signing role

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

> Replace `10.200.0.0/24` with your jump-box subnet CIDR(s). `source-address` is intentionally omitted from `allowed_critical_options` so clients cannot override it with `--source-address 0.0.0.0/0`.

### Step 3: Store shared Kong / ServiceNow credentials in Vault KV v2

Run on **all 3 Vaults** (and update all 3 whenever rotating Kong credentials):

```bash
vault kv put secret/ocp-breakglass/kong \
  url="https://kong.internal.example.com/servicenow" \
  api_key="<shared-kong-api-key>" \
  bearer_token="<optional-shared-bearer-token>"
```

### Step 4: Create policy & map break-glass LDAP group (RSA MFA via Web UI)

```bash
vault policy write oc-vault-ssh-breakglass -<<'EOF'
path "ssh-ocp-core/sign/breakglass-core" {
  capabilities = ["update"]
}

path "secret/data/ocp-breakglass/kong" {
  capabilities = ["read"]
}

# Only needed if using --host-ca-mount
path "ssh-ocp-host/config/ca" {
  capabilities = ["read"]
}
EOF

vault write auth/ldap/groups/<ocp-breakglass-ldap-group> \
  policies="oc-vault-ssh-breakglass"
```

Confirm with your Vault team that RSA MFA is enforced at **login time** (Login MFA), not as Path/Step-up MFA on the signing or KV paths.

### Step 5: *(Optional)* Host CA (`ssh-ocp-host`)

Only required if using `--host-ca-mount` or `--host-ca-file` instead of `~/.ssh/known_hosts`:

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

Sign each node's `/etc/ssh/ssh_host_ed25519_key.pub` (including both FQDN and `NodeInternalIP` in `valid_principals` if connecting by IP), deploy the certificate to the node, and configure `HostCertificate` in `sshd_config.d/`.

---

## 2. Safe OpenShift `MachineConfig` Rollout (Unified 3-CA Bundle)

### Step 1: Combine and encode the 3 User CA public keys

```bash
cat trusted-user-ca-r1.pem trusted-user-ca-r2.pem trusted-user-ca-r3.pem > trusted-user-ca-keys.pem
wc -l trusted-user-ca-keys.pem   # Expect: 3
ssh-keygen -lf trusted-user-ca-keys.pem  # Record each region's fingerprint for Splunk

# Linux (GNU):
printf 'data:text/plain;charset=utf-8;base64,%s\n' "$(base64 -w0 trusted-user-ca-keys.pem)"
# macOS:
printf 'data:text/plain;charset=utf-8;base64,%s\n' "$(base64 < trusted-user-ca-keys.pem | tr -d '\n')"
```

Replace `data:,REPLACE_WITH_VAULT_CA_PUBLIC_KEY%0A` in both `99-master-ssh-vault-ca` and `99-worker-ssh-vault-ca` inside [manifests/ssh-vault-ca-mc.yaml](../manifests/ssh-vault-ca-mc.yaml) (and add manifests for any custom MCPs such as `infra` or `worker-virt`).

### Step 2: Check `sshd_config.d/` ordering before rollout

```bash
oc debug node/<node-name> -- chroot /host sh -c 'ls -la /etc/ssh/sshd_config.d/ && sshd -T | grep -E "trustedusercakeys|loglevel"'
```

Ensure no earlier file sets conflicting `LogLevel` or `TrustedUserCAKeys` (OpenSSH uses first-match-wins).

### Step 3: Pause `MachineConfigPool`s, apply via GitOps, then unpause one at a time

```bash
oc patch mcp master --type=merge -p '{"spec":{"paused":true}}'
oc patch mcp worker --type=merge -p '{"spec":{"paused":true}}'

# After GitOps applies manifests/ssh-vault-ca-mc.yaml:
oc get mc 99-master-ssh-vault-ca 99-worker-ssh-vault-ca

# Plan VM live-migration / maintenance window before rebooting workers:
oc patch mcp worker --type=merge -p '{"spec":{"paused":false}}'
oc wait --for=condition=Updated mcp/worker --timeout=60m

oc patch mcp master --type=merge -p '{"spec":{"paused":false}}'
oc wait --for=condition=Updated mcp/master --timeout=60m
```

### Step 4: Verify `sshd` configuration on a node

```bash
oc debug node/<node-name> -- chroot /host sh -c 'sshd -T | grep -E "trustedusercakeys|loglevel" && wc -l /etc/ssh/trusted-user-ca-keys.pem'
```

Expected: `trustedusercakeys /etc/ssh/trusted-user-ca-keys.pem`, `loglevel verbose`, and `3` lines.

---

## 3. Regional Config Files & Environment Variables

Create one config file per region on the jump box (do **not** store `vault_token` in these files):

```bash
mkdir -p ~/.config/oc-vault-ssh && chmod 700 ~/.config/oc-vault-ssh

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

**Precedence:**
- **Vault settings:** Env vars (`VAULT_ADDR`, `VAULT_NAMESPACE`, `VAULT_CACERT`) > `--config` file (default `~/.config/oc-vault-ssh/config`).
- **Vault token:** `VAULT_TOKEN` env var > `~/.vault-token` > `VAULT_ROLE_ID` + `VAULT_SECRET_ID` > hidden interactive prompt.

> **Multi-region warning:** `~/.vault-token` does not record which Vault URL issued it. Unset `VAULT_TOKEN` and avoid leaving a stale `~/.vault-token` when switching regions so `oc-vault-ssh` prompts cleanly for the target region's token.

---

## 4. Usage Examples

1. Open the target region's **Vault Web UI**, sign in with **LDAP + RSA MFA**, and copy your short-lived token.
2. Run `oc breakglass` and paste the token at the hidden prompt:

```bash
# Node hostname using Region 1 Vault
unset VAULT_TOKEN
oc breakglass worker-0.ocp-r1.example.com \
  --config ~/.config/oc-vault-ssh/r1.conf \
  --ticket CHG0012345 \
  --ci ocp-r1-prod

# Direct IP (skips apiserver lookup) with Region 2 DR failover
oc breakglass 10.100.12.34 \
  --config ~/.config/oc-vault-ssh/r2.conf \
  --ticket CHG0012345 \
  --ci ocp-r1-prod \
  --known-hosts ~/.ssh/known_hosts

# Print version
oc breakglass --version
```

---

## 5. Splunk `sshd` Audit Log Extraction

With `LogLevel VERBOSE` in `/etc/ssh/sshd_config.d/50-vault-ca.conf`:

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

Correlate `cert_serial` against **Vault audit logs** from all 3 regions to get the verified LDAP username.
