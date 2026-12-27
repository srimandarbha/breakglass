# Local Single Node OKD (SNO) Lab Testing Guide

This guide walks through testing `oc breakglass` end-to-end against a local **Single Node OKD (SNO)** cluster using:
- A local **HashiCorp Vault dev server** (real SSH User CA + KV v2 + least-privilege policy + non-root token)
- [mock_snow.py](mock_snow.py) (local Kong + ServiceNow `change_request` simulator)
- Your local **SNO OKD** node

---

## Mock ServiceNow Test Tickets

`lab/mock_snow.py` requires header `apikey: local-test-apikey` (returns `401` otherwise) and serves dynamic UTC windows relative to the current time:

| Ticket | Approval | State | CI | UTC Window | Expected Result |
| --- | --- | --- | --- | --- | --- |
| `CHG0010001` | `approved` | `Implement` | `okd-sno-local` | `-1h` to `+1h` | **PASS** — signs cert & opens `core` shell |
| `CHG0010002` | `approved` | `Implement` | `okd-sno-local` | `-10m` to `+90s` | **PASS** — caps `--ttl 10m` to ~`90s` |
| `CHG0010003` | `requested` | `Assess` | `okd-sno-local` | `-1h` to `+1h` | **FAIL** — not approved |
| `CHG0010004` | `approved` | `Implement` | `other-cluster` | `-1h` to `+1h` | **FAIL** — CI mismatch |
| `CHG0010005` | `approved` | `Scheduled` | `okd-sno-local` | `+1h` to `+2h` | **FAIL** — window not started |
| `CHG0010006` | `approved` | `Implement` | `okd-sno-local` | `-2h` to `-1h` | **FAIL** — window expired |
| `CHG9999999` | — | — | — | — | **FAIL** — ticket not found |

---

## 0. Install `oc breakglass` Locally (No `sudo` Needed)

Since `~/.local/bin` is normally already on `PATH`:

```bash
mkdir -p ~/.local/bin
install -m 0755 ./oc-breakglass ~/.local/bin/oc-breakglass
oc plugin list
oc breakglass --version
```

*(Alternatively, system-wide: `sudo install -m 0755 ./oc-breakglass /usr/local/bin/oc-breakglass`.)*

---

## 1. Start HashiCorp Vault Locally (Dev Mode)

In **Terminal 1** (keep running):

```bash
vault server -dev -dev-root-token-id="root" -dev-listen-address="127.0.0.1:8200"
```

*(Or via Podman/Docker: `podman run --rm -p 127.0.0.1:8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault:latest`.)*

In **Terminal 2**, configure Vault to mimic production:

```bash
export VAULT_ADDR="http://127.0.0.1:8200"
export VAULT_TOKEN="root"

# 1. Enable SSH User CA engine
vault secrets enable -path=ssh-ocp-core ssh
vault write ssh-ocp-core/config/ca generate_signing_key=true key_type=ed25519
vault read -field=public_key ssh-ocp-core/config/ca > /tmp/trusted-user-ca-keys.pem

# 2. Create signing role
#    (In production, lock default_critical_options.source-address to your jump-box CIDR
#     and omit source-address from allowed_critical_options.)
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
  "allowed_extensions": "permit-pty",
  "default_extensions": {
    "permit-pty": ""
  }
}
EOF

# 3. Store mock Kong + ServiceNow credentials in KV v2
vault kv put secret/ocp-breakglass/kong \
  url="http://127.0.0.1:9000" \
  api_key="local-test-apikey"

# 4. Create the least-privilege policy
vault policy write oc-vault-ssh-breakglass -<<'EOF'
path "ssh-ocp-core/sign/breakglass-core" {
  capabilities = ["update"]
}
path "secret/data/ocp-breakglass/kong" {
  capabilities = ["read"]
}
path "ssh-ocp-host/config/ca" {
  capabilities = ["read"]
}
EOF

# 5. Mint a short-lived non-root token (mimics the token copied from Vault Web UI after LDAP + RSA MFA)
TEST_TOKEN=$(vault token create -policy="oc-vault-ssh-breakglass" -ttl="15m" -field=token)
echo "Copy this token when prompted: $TEST_TOKEN"
```

---

## 2. Start the Mock Kong + ServiceNow Server

In **Terminal 3** (keep running):

```bash
python3 lab/mock_snow.py
```

---

## 3. Configure Your Local SNO OKD Node

In **Terminal 2**:

### Step 1: Pre-check `sshd_config.d/` ordering

```bash
NODE=$(oc get nodes -o jsonpath='{.items[0].metadata.name}')
NODE_IP=$(oc get node "$NODE" -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
echo "Node: $NODE  IP: $NODE_IP"

oc debug node/"$NODE" -- chroot /host sh -c 'ls -la /etc/ssh/sshd_config.d/ && sshd -T | grep -E "trustedusercakeys|pubkeyauthentication|loglevel"'
```

### Step 2: Apply the `MachineConfig` (`master` role only for SNO)

```bash
# Confirm the CA file is NOT empty before building the MachineConfig
cat /tmp/trusted-user-ca-keys.pem   # must start with: ssh-ed25519 AAAA...
CA_B64=$(base64 -w0 /tmp/trusted-user-ca-keys.pem)
test -n "$CA_B64" || { echo "CA_B64 is empty! Re-export from Vault first."; exit 1; }

cat > /tmp/sno-vault-ca-mc.yaml <<EOF
apiVersion: machineconfiguration.openshift.io/v1
kind: MachineConfig
metadata:
  name: 99-master-ssh-vault-ca
  labels:
    machineconfiguration.openshift.io/role: master
spec:
  config:
    ignition:
      version: 3.2.0
    storage:
      files:
        - path: /etc/ssh/trusted-user-ca-keys.pem
          mode: 0644
          overwrite: true
          contents:
            source: data:text/plain;charset=utf-8;base64,${CA_B64}
        - path: /etc/ssh/sshd_config.d/50-vault-ca.conf
          mode: 0644
          overwrite: true
          contents:
            source: data:,TrustedUserCAKeys%20%2Fetc%2Fssh%2Ftrusted-user-ca-keys.pem%0APubkeyAuthentication%20yes%0ALogLevel%20VERBOSE%0A
EOF

oc apply -f /tmp/sno-vault-ca-mc.yaml
oc wait --for=condition=Updated mcp/master --timeout=20m
```

> **SNO Reboot Note:** The single `crc` VM reboots once to apply the `MachineConfig`, so `oc wait` may print `http2: client connection lost`. That is normal — check recovery with `crc status` and `oc get mcp master` (expect `UPDATED=True`, `UPDATING=False`).

### Step 3: Verify `sshd` config & seed `known_hosts`

```bash
oc debug node/"$NODE" -- chroot /host sh -c 'sshd -T | grep -E "trustedusercakeys|loglevel" && cat /etc/ssh/trusted-user-ca-keys.pem'

# CRC (OpenShift Local) user-mode networking forwards SSH on 127.0.0.1:2222 -> VM :22
# (192.168.126.11:22 is NOT directly routable from the host).
ss -tln | grep 2222
ssh-keyscan -p 2222 127.0.0.1 >> ~/.ssh/known_hosts
```

Expected:
```text
trustedusercakeys /etc/ssh/trusted-user-ca-keys.pem
loglevel verbose
ssh-ed25519 AAAA...
```

*(If your SNO uses CRC `system` networking or a directly routable VM IP, seed `ssh-keyscan -H "$NODE_IP" >> ~/.ssh/known_hosts` and omit `--port 2222` below.)*

---

## 4. Configure `oc breakglass` & Run End-to-End Tests

Create the local config file:

```bash
mkdir -p ~/.config/oc-vault-ssh
cat > ~/.config/oc-vault-ssh/local.conf <<'EOF'
vault_addr=http://127.0.0.1:8200
EOF
unset VAULT_ADDR VAULT_TOKEN   # ensure env vars don't override local.conf or skip the hidden prompt
```

### Hidden Prompt & Happy-Path Test (CRC)

Paste `$TEST_TOKEN` when prompted (`Enter Vault token (input hidden):`):

```bash
# Connects via CRC's forwarded port 127.0.0.1:2222 (also works even while OKD is Unreachable!)
oc breakglass 127.0.0.1 --port 2222 \
  --config ~/.config/oc-vault-ssh/local.conf \
  --ticket CHG0010001 \
  --ci okd-sno-local
```

### TTL Clamping & Negative Fail-Closed Tests

*(Optionally run `export VAULT_TOKEN="$TEST_TOKEN"` temporarily to avoid re-pasting on every command, then `unset VAULT_TOKEN` afterward.)*

```bash
# TTL clamping (~90s remaining -> prints "Capping requested TTL 10m -> ...")
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG0010002 --ci okd-sno-local --ttl 10m

# Negative tests (all must fail BEFORE key generation or Vault signing)
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG0010003 --ci okd-sno-local  # not approved
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG0010004 --ci okd-sno-local  # CI mismatch
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG0010005 --ci okd-sno-local  # future window
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG0010006 --ci okd-sno-local  # expired
oc breakglass 127.0.0.1 --port 2222 --config ~/.config/oc-vault-ssh/local.conf --ticket CHG9999999 --ci okd-sno-local  # not found
```

---

## 5. Verify `sshd` Audit Logs & Troubleshooting

Inside the SSH session (or via `oc debug`):

```bash
sudo journalctl -u sshd -n 20 --no-pager | grep -E "Accepted publickey|ED25519-CERT"
```

Confirm the log line includes `ED25519-CERT`, `ID ticket=CHG0010001;user=<your-user>;node=127.0.0.1`, `(serial ...)`, and the Vault CA fingerprint.

### Common CRC Gotchas
- **Empty CA file on node:** Check `oc debug node/crc -- chroot /host cat /etc/ssh/trusted-user-ca-keys.pem`. Remember `vault server -dev` generates a new CA key if restarted.
- **Source IP in CRC:** `gvproxy` forwards from **`192.168.127.1`** inside the VM (not `127.0.0.1`) — use `192.168.127.1/32` if testing `default_critical_options.source-address`.
- **Direct IP timeout:** `192.168.126.11:22` times out under CRC user-mode networking; always use `127.0.0.1 --port 2222`.
- **Checking auth rejection reason:**
  ```bash
  oc debug node/crc -- chroot /host sh -c '
    sshd -T | grep -E "trustedusercakeys|pubkeyauthentication|loglevel"
    cat /etc/ssh/trusted-user-ca-keys.pem
    journalctl -u sshd -n 25 --no-pager
  '
  ```

---

## 6. Clean Up

- Stop `vault server -dev` (Terminal 1, `Ctrl+C`) and `python3 lab/mock_snow.py` (Terminal 3, `Ctrl+C`).
- Delete temp files:
  ```bash
  rm -f /tmp/trusted-user-ca-keys.pem /tmp/sno-vault-ca-mc.yaml ~/.config/oc-vault-ssh/local.conf
  unset VAULT_TOKEN
  ```
- Optionally remove the `MachineConfig` from SNO:
  ```bash
  oc delete mc 99-master-ssh-vault-ca
  ```
