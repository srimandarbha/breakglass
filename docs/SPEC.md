# Technical Specification: `oc-breakglass` (`oc-vault-ssh`)

> This specification is self-contained for rebuilding the `oc-breakglass` CLI plugin cleanly from scratch (Go module name `oc-vault-ssh`, compiled binary name `oc-breakglass`, invoked as `oc breakglass`).

## 1. Repository Layout

```text
breakglass/
├── main.go
├── main_test.go
├── go.mod
├── go.sum
├── Makefile
├── .gitignore                          # ignores oc-breakgla*
├── README.md
├── manifests/
│   └── ssh-vault-ca-mc.yaml            # Master & worker MachineConfig templates
├── lab/
│   ├── LOCAL_SNO_TESTING.md
│   └── mock_snow.py
└── docs/
    ├── INTENT.md
    ├── SPEC.md
    ├── SETUP.md
    ├── REQUIREMENTS_AND_IMPLEMENTATION.md
    └── DAY2_SRE_PLUGIN_USE_CASES.md
```

## 2. Go Module & Dependency Pins

- **Module path**: `oc-vault-ssh`
- **Go version**: `1.24.0`
- **Direct dependencies**:
  - `github.com/hashicorp/vault/api v1.16.0`
  - `golang.org/x/crypto v0.36.0`
  - `golang.org/x/term v0.30.0`
  - `k8s.io/api v0.32.3`
  - `k8s.io/apimachinery v0.32.3`
  - `k8s.io/client-go v0.32.3`

## 3. Execution Flow & Exact Contracts

### 3.1 CLI Parsing (`parseFlags` & `reorderFlags`)
- Uses Go's stdlib `flag.FlagSet` (`flag.ExitOnError`).
- Because stdlib `flag` stops parsing at the first positional argument, **reorder flags appearing after positional arguments ahead of them** so `oc breakglass <node> --ticket CHG...` works:
  - Preserve `--flag=value` tokens as-is.
  - Recognize boolean flags via `IsBoolFlag() bool` so they do not consume the following token.
  - For non-boolean known flags without `=`, consume the next argument as the flag's value.
  - Stop reordering at `--`: if no positional argument preceded `--`, keep `--` in the positional slice passed to `fs.Parse` so flags after `--` remain positional; otherwise append the tokens after `--` to the positional slice.
- `--version` prints `oc-breakglass <version>\n` (`var version = "dev"`) and exits `0`.
- Accept target node via `--node` or positional arg 0 (never both). Error and exit if missing or extra positional arguments remain.

### 3.2 Load Vault Config & Authenticate
1. Initialize `vault.DefaultConfig()` and call `vaultCfg.ReadEnvironment()`.
2. Load config file (`--config`, or default `~/.config/oc-vault-ssh/config` if unset):
   - Ignore `os.IsNotExist` **only** when `--config` is empty (default path). An explicit missing `--config` file returns an error.
   - Parse line-by-line `key=value`:
     - Trim whitespace; ignore empty lines and lines starting with `#` or `;`.
     - Split on the first `=`; return an error with line number if `=` is missing.
     - Lowercase and trim the key; trim the value and strip one pair of matching surrounding `"` or `'` quotes if present.
   - Apply file values **only** when the corresponding env var is empty:
     - `vault_addr` → `vaultCfg.Address` (when `VAULT_ADDR` is empty)
     - `vault_cacert` → `vaultCfg.ConfigureTLS(&vault.TLSConfig{CACert: cacert})` (when `VAULT_CACERT` is empty)
     - `vault_namespace` → returned and applied via `vaultClient.SetNamespace(ns)` (when `VAULT_NAMESPACE` is empty)
3. Resolve Vault token strictly in order (`ensureVaultToken`):
   1. `VAULT_TOKEN` env var (already populated by `vault.NewClient`)
   2. `~/.vault-token` file (trimmed)
   3. AppRole (`VAULT_ROLE_ID` + `VAULT_SECRET_ID` → `Write("auth/approle/login", {"role_id", "secret_id"})`)
   4. Hidden interactive terminal prompt (`term.ReadPassword` on stdin if `term.IsTerminal`, prompt written to stderr: `Enter Vault token (input hidden): `)
   - No `--token` CLI flag. Reject empty token input.

### 3.3 ServiceNow Change Request Gate (when `--ticket` is provided)
1. **Read Kong credentials from Vault** (`--kong-secret-path`, default `secret/data/ocp-breakglass/kong`):
   - Support KV v2 (nested `secret.Data["data"]` map) and fall back seamlessly to KV v1 (`secret.Data`).
   - Fields: `url` (required; trailing `/` stripped), `api_key` (optional, sent as header `apikey`), `bearer_token` (optional, sent as header `Authorization: Bearer <token>`).
2. **Query ServiceNow via Kong** (`GET`, `Accept: application/json`, 10s HTTP client timeout):
   - Endpoint: `<url>/api/now/table/change_request`
   - Query params:
     - `sysparm_query=number=<ticket>`
     - `sysparm_display_value=all`
     - `sysparm_fields=number,state,approval,cmdb_ci,start_date,end_date`
     - `sysparm_limit=1`
   - Response JSON shape:
     ```json
     {
       "result": [
         {
           "number": { "display_value": "...", "value": "..." },
           "state": { "display_value": "...", "value": "..." },
           "approval": { "display_value": "...", "value": "..." },
           "cmdb_ci": { "display_value": "...", "value": "..." },
           "start_date": { "display_value": "...", "value": "..." },
           "end_date": { "display_value": "...", "value": "..." }
         }
       ]
     }
     ```
3. **Fail-closed checks** (all before generating any SSH key):
   - Require HTTP `200 OK` (on non-200, read up to 512 bytes of body for the error message) and `len(result) > 0`.
   - Require `approval.value` OR `approval.display_value` to equal `"approved"` (case-insensitive).
   - When `--ci` is supplied, require trimmed `cmdb_ci.display_value` to equal trimmed `--ci` (case-insensitive).
   - Require non-empty `start_date.value` and `end_date.value`.
   - Parse timestamps into UTC (`parseSnowUTC`) accepting these exact layouts:
     1. `"2006-01-02 15:04:05"` (treated as UTC)
     2. `time.RFC3339` (converted to UTC)
     3. `"2006-01-02T15:04:05"` (treated as UTC)
   - Require `nowUTC >= startUTC` and `nowUTC <= endUTC`.
   - Print confirmation line to stderr.
4. **TTL clamping (`capTTLToWindow`)**:
   - Parse `--ttl` via `time.ParseDuration`.
   - Compute `remaining := time.Until(endUTC)`; error if `<= 0`.
   - If `requested > remaining`, truncate `remaining` to whole seconds (`Truncate(time.Second)`); error if `< 1s`; otherwise replace `cfg.ttl` with `capped.String()` and log the cap to stderr.

### 3.4 Node Address Resolution (`resolveTarget`)
- If target is empty or already parses as an IP (`net.ParseIP(target) != nil`), return target immediately without touching Kubernetes.
- Otherwise pick kubeconfig from `--kubeconfig` → `KUBECONFIG` env var → `~/.kube/config`.
- Use `client-go` with `restCfg.Timeout = 3 * time.Second` and a `3s` context timeout to fetch `CoreV1().Nodes().Get(ctx, target, ...)`.
- Return the first `corev1.NodeInternalIP` address found; if kubeconfig, client init, or API lookup fails (or no `NodeInternalIP` exists), emit a warning to stderr and fall back to the raw target string.

### 3.5 Ephemeral Key Generation & Vault Signing
- Generate an Ed25519 key pair strictly in memory (`crypto/ed25519.GenerateKey(rand.Reader)`). Never write the private key to disk, Vault, or `ssh-agent`.
- Format public key via `ssh.NewPublicKey` + `ssh.MarshalAuthorizedKey`.
- Construct `key_id`:
  - `user := os.Getenv("USER")` (default `"unknown"` if empty)
  - Without `--ticket`: `user=<USER>;node=<NODE>`
  - With `--ticket`: `ticket=<CLEAN_TICKET>;user=<USER>;node=<NODE>`, where `<CLEAN_TICKET>` trims whitespace and replaces spaces with `_`.
- Write to `<trim-slash(mount)>/sign/<role>` with payload:
  ```json
  {
    "public_key": "<authorized_key>",
    "valid_principals": "<principal>",
    "ttl": "<capped_ttl>",
    "key_id": "<key_id>",
    "critical_options": { "source-address": "<sourceIP>" } // only when --source-address is set
  }
  ```
- Parse `signed_key` via `ssh.ParseAuthorizedKey` and assert type `*ssh.Certificate`.

### 3.6 Native SSH Session (`runNativeSSH` & `buildHostKeyCallback`)
- Build strict `ssh.HostKeyCallback` in precedence order:
  1. `--host-ca-file` (read local Host CA public key file)
  2. `--host-ca-mount` (read `<trim-slash(mount)>/config/ca` → `public_key` from Vault)
     - Both Host CA modes use `ssh.CertChecker{IsHostAuthority: ...}` comparing exact marshaled CA public keys.
  3. `--known-hosts` (or `~/.ssh/known_hosts` if unset) using `golang.org/x/crypto/ssh/knownhosts.New`.
- Build client signer via `ssh.NewSignerFromKey(priv)` + `ssh.NewCertSigner(cert, baseSigner)`.
- Dial TCP `net.JoinHostPort(targetHost, cfg.port)` with `15s` dial timeout and `15s` SSH handshake timeout, wrapped with `signal.NotifyContext(..., os.Interrupt, syscall.SIGTERM)` that closes the SSH client on cancellation.
- Wire `session.Stdin/Stdout/Stderr` to `os.Stdin/Stdout/Stderr`.
- When stdin is a TTY:
  - Switch stdin to raw mode (`term.MakeRaw`) and defer `term.Restore`.
  - Query window size (fallback `80x24`), `TERM` (fallback `xterm-256color`), and request PTY with `ECHO: 1`, `TTY_OP_ISPEED: 14400`, `TTY_OP_OSPEED: 14400`.
  - Listen for `syscall.SIGWINCH` and forward `session.WindowChange(h, w)`.
- Call `session.Shell()` and return `session.Wait()`.

## 4. CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--node` | _(or positional arg 0)_ | OpenShift node name or IP address. |
| `--port` | `22` | Target SSH port. |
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
| `--version` | `false` | Print `oc-breakglass <version>` and exit. |

## 5. Environment Variables

| Variable | Description |
| --- | --- |
| `VAULT_ADDR` | Vault server URL (plus standard `VAULT_NAMESPACE`, `VAULT_CACERT`, etc.). |
| `VAULT_TOKEN` | Pre-issued Vault token (highest priority; overrides `~/.vault-token`, AppRole, and interactive prompt). |
| `VAULT_ROLE_ID` | AppRole `role_id` (used when `VAULT_TOKEN` and `~/.vault-token` are unset). |
| `VAULT_SECRET_ID` | AppRole `secret_id` (used when `VAULT_TOKEN` and `~/.vault-token` are unset). |
| `KUBECONFIG` | Optional default kubeconfig path for node-name resolution. |
| `USER` | Operator username embedded in certificate `key_id` (falls back to `"unknown"`). |

## 6. Unit Test Contract (`main_test.go`)

A clean-room rebuild should include unit tests verifying:
1. `TestParseSnowUTC` — standard `"2006-01-02 15:04:05"`, whitespace trimming, RFC3339 `Z`, RFC3339 offset conversion to UTC, ISO-like without timezone as UTC, plus empty, whitespace-only, invalid format, and invalid calendar date errors.
2. `TestCapTTLToWindow` — shorter-than-window unchanged, longer-than-window capped and truncated to whole seconds, sub-second remaining errors, expired errors, invalid duration errors.
3. `TestLoadConfigFile` — `#`/`;` comments, blank lines, quotes (`"`/`'`), case-insensitive keys, missing default ignored (`nil, nil`), missing explicit path errors, malformed line without `=` errors.
4. `TestApplyVaultConfigFromFile` — applies file values when env vars are unset; env vars override file values.
5. `TestReadTokenFile` — returns `""` when absent; reads and trims `~/.vault-token`.
6. `TestReorderFlags` — moves `--flag val`, `--flag=val`, and bool flags after positional arg ahead of it; stops reordering at `--` so tokens after `--` stay positional.

## 7. Build, Install & Verification (`Makefile`)

- Unit tests:
  - `make test` → `go test -v ./...`
  - CI/verification → `go test -v -race ./...`
- Static build flags: `CGO_ENABLED=0`, `LDFLAGS="-s -w"`, binary name `oc-breakglass`:
  - `make build` → `./oc-breakglass`
  - `make build-linux-amd64` → `./oc-breakglass-linux-amd64`
  - `make build-linux-arm64` → `./oc-breakglass-linux-arm64`
- Install `oc` plugin:
  - `make install` → `install -m 0755 oc-breakglass /usr/local/bin/oc-breakglass` (invoked as `oc breakglass`)

## 8. Companion Non-Code Files for Full Clean-Room Rebuild

When rebuilding from specs in a new workspace without copying `main.go`, bring:
- `docs/` (this file, [INTENT.md](INTENT.md), [SETUP.md](SETUP.md), [REQUIREMENTS_AND_IMPLEMENTATION.md](REQUIREMENTS_AND_IMPLEMENTATION.md))
- [manifests/ssh-vault-ca-mc.yaml](../manifests/ssh-vault-ca-mc.yaml) (for OpenShift `MachineConfig` rollout)
- Optional local test lab: [lab/mock_snow.py](../lab/mock_snow.py) and [lab/LOCAL_SNO_TESTING.md](../lab/LOCAL_SNO_TESTING.md)
