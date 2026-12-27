# `oc-vault-ssh`

Standalone Go `oc` CLI plugin for break-glass SSH access to OpenShift Virtualization (RHCOS) nodes using **HashiCorp Vault SSH Secrets Engine (CA mode)**, **ephemeral in-memory Ed25519 keys**, **ServiceNow CHG validation via Kong** (credentials loaded from Vault KV v2), and Go's **native SSH client**.

## Features

- Zero static SSH key rotation on cluster nodes (trust Vault User CA once via `MachineConfig`).
- Works even when the Kubernetes API server is unreachable (pass node IP directly, or fall back to raw host after a 3s timeout).
- Operators authenticate via **Vault Web UI LDAP + RSA MFA** (or `VAULT_TOKEN` / `~/.vault-token` / AppRole) with a hidden interactive token prompt and per-region `--config` files — Kong credentials are fetched from Vault KV v2 (`secret/data/ocp-breakglass/kong`).
- Fails closed on unapproved tickets, CI mismatches, or requests outside `[start_date, end_date]` before generating any key.
- Automatically caps `--ttl` to the remaining ServiceNow maintenance window.
- Strict host verification via Vault SSH Host CA (`--host-ca-file` or `--host-ca-mount`) or `known_hosts`.
- Zero runtime dependency on `/usr/bin/ssh` or `ssh-agent`.

## Quick Start

```bash
# Build & test
go test -v -race ./...
make build-linux-amd64
make install   # installs to /usr/local/bin/oc-breakglass (invoked as: oc breakglass)

# Log in to the region's Vault Web UI (LDAP + RSA MFA) and copy your token, then run:
# (prompts silently for the Vault token if VAULT_TOKEN / ~/.vault-token / AppRole are unset)
oc breakglass worker-01 \
  --config ~/.config/oc-vault-ssh/r1.conf \
  --ticket CHG0012345 \
  --ci ocp-prod-cluster-01 \
  --host-ca-mount ssh-ocp-host
```

See [docs/REQUIREMENTS_AND_IMPLEMENTATION.md](docs/REQUIREMENTS_AND_IMPLEMENTATION.md), [docs/INTENT.md](docs/INTENT.md), [docs/SPEC.md](docs/SPEC.md), and [docs/SETUP.md](docs/SETUP.md) for the Approach B 3-region plan, Vault/Host CA setup, safe `MachineConfig` rollout, and Splunk audit log queries.
