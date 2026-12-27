# Technical Specification: `oc-vault-ssh`

## 1. Repository Layout

```text
oc-vault-ssh/
├── main.go
├── main_test.go
├── go.mod
├── Makefile
├── manifests/
│   └── ssh-vault-ca-mc.yaml
├── docs/
│   ├── INTENT.md
│   ├── SPEC.md
│   └── SETUP.md
└── README.md
```

## 2. Execution Flow

1. **Load Vault Config & Authenticate**:
   - Reads `VAULT_ADDR`, `VAULT_NAMESPACE`, and `VAULT_CACERT` from environment variables (`vault.DefaultConfig().ReadEnvironment()`), falling back to `--config` (default `~/.config/oc-vault-ssh/config`, key=value format).
   - Resolves Vault token in order: `VAULT_TOKEN` env var → `~/.vault-token` → AppRole (`VAULT_ROLE_ID` + `VAULT_SECRET_ID` against `auth/approle/login`) → hidden interactive terminal prompt (`term.ReadPassword`, e.g. for tokens copied from Vault Web UI after LDAP + RSA MFA).
2. **ServiceNow Change Request Gate** (when `--ticket` is provided):
   - Read Kong credentials from Vault KV v2 at `--kong-secret-path` (default: `secret/data/ocp-breakglass/kong`; also works with KV v1).
   - Expected secret fields: `url` (required), `api_key` (optional, sent as `apikey`), `bearer_token` (optional, sent as `Authorization: Bearer <token>`).
   - Query `<url>/api/now/table/change_request?sysparm_query=number=<ticket>&sysparm_display_value=all&sysparm_fields=number,state,approval,cmdb_ci,start_date,end_date&sysparm_limit=1` (10s timeout).
   - Fail closed unless `approval` is `approved`, `cmdb_ci.display_value` matches `--ci` (when `--ci` is supplied), and current UTC time is within `[start_date, end_date]`.
   - Clamp `--ttl` via `capTTLToWindow` to the remaining window truncated to whole seconds (errors if `< 1s` remains or expired).
3. **Node Address Resolution**:
   - Skip Kubernetes API lookup if `--node` is already an IP address.
   - Otherwise query the node via `client-go` (3s timeout) for `NodeInternalIP`, falling back to the raw `--node` value if kubeconfig or the API server is unavailable.
4. **Ephemeral Key Generation & Signing**:
   - Generate an Ed25519 key pair strictly in memory (`crypto/ed25519.GenerateKey`).
   - Sign the public key at `<mount>/sign/<role>` with `valid_principals`, capped `ttl`, `key_id` (`ticket=<CHG>;user=<USER>;node=<NODE>`, or `user=<USER>;node=<NODE>` without `--ticket`), and optional `critical_options.source-address`.
5. **Native SSH Session**:
   - Build a strict `ssh.HostKeyCallback` using `--host-ca-file`, live Vault Host CA (`<host-ca-mount>/config/ca`), or `--known-hosts` (`~/.ssh/known_hosts`).
   - Connect to `<target>:22` using `golang.org/x/crypto/ssh` + `ssh.NewCertSigner` (15s dial/handshake timeout).
   - Put stdin in raw mode via `golang.org/x/term`, request a PTY, forward `SIGWINCH` window changes, and handle `SIGINT`/`SIGTERM` cleanly.

## 3. CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--node` | _(or positional arg 0)_ | OpenShift node name or IP address. |
| `--mount` | `ssh-ocp-core` | Vault SSH secrets engine mount path. |
| `--role` | `breakglass-core` | Vault SSH signing role name. |
| `--principal` | `core` | SSH certificate valid principal (user). |
| `--ttl` | `10m` | Requested certificate TTL (capped by ServiceNow `end_date` and Vault role `max_ttl`). |
| `--source-address` | `""` | Optional `source-address` CIDR critical option. |
| `--kubeconfig` | `""` | Path to kubeconfig (defaults to `KUBECONFIG` or `~/.kube/config`). |
| `--ticket` | `""` | ServiceNow change ticket ID validated via Kong and embedded in `key_id`. |
| `--ci` | `""` | Expected ServiceNow CMDB CI / cluster name. |
| `--kong-secret-path` | `secret/data/ocp-breakglass/kong` | Vault KV v2 path containing Kong URL and credentials. |
| `--host-ca-mount` | `""` | Vault SSH mount path for live Host CA verification (`<mount>/config/ca`). |
| `--host-ca-file` | `""` | Local file containing the Vault SSH Host CA public key. |
| `--known-hosts` | `""` | Path to `known_hosts` file (defaults to `~/.ssh/known_hosts`). |
| `--config` | `""` | Path to Vault config file (defaults to `~/.config/oc-vault-ssh/config`). |
| `--version` | `false` | Print version and exit. |

## 4. Environment Variables

| Variable | Description |
| --- | --- |
| `VAULT_ADDR` | Vault server URL (plus standard `VAULT_NAMESPACE`, `VAULT_CACERT`, etc.). |
| `VAULT_TOKEN` | Pre-issued Vault token (highest priority; overrides `~/.vault-token`, AppRole, and interactive prompt). |
| `VAULT_ROLE_ID` | AppRole `role_id` (used when `VAULT_TOKEN` is unset). |
| `VAULT_SECRET_ID` | AppRole `secret_id` (used when `VAULT_TOKEN` is unset). |
| `KUBECONFIG` | Optional default kubeconfig path for node-name resolution. |
| `USER` | Operator username embedded in certificate `key_id`. |

## 5. Build & Verification

- Unit tests with race detector: `go test -v -race ./...`
- Static cross-compilation (`CGO_ENABLED=0 -ldflags="-s -w"`):
  - `make build-linux-amd64`
  - `make build-linux-arm64`
- Install `oc` plugin: `make install` (copies to `/usr/local/bin/oc-breakglass`, invoked as `oc breakglass`).
