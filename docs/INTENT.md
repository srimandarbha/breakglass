# Intent: `oc-vault-ssh`

## Problem Statement
Currently, break-glass SSH access to OpenShift Virtualization (RHCOS) nodes as the `core` user relies on a single static SSH key/certificate per cluster stored in HashiCorp Vault KV v2. Every time that key is used—even on a single node—an Ansible job must rotate the key across all nodes in the cluster and update Vault. This creates operational toil, unnecessary blast radius, and friction during outages when the Kubernetes API server is unavailable.

## Goal
Replace static KV v2 SSH key rotation with **HashiCorp Vault's SSH Secrets Engine (CA mode)** and a standalone Go `oc` CLI plugin (`oc-vault-ssh`) that:
1. Eliminates per-login key rotation on cluster nodes (nodes trust a static Vault User CA public key once via `MachineConfig`).
2. Issues **short-lived, ephemeral Ed25519 SSH certificates** generated strictly in memory on the operator's machine.
3. Enforces **ServiceNow Change Request (`CHG`) governance** (approval status, CI match, and UTC maintenance window check) via Kong before generating or signing any key.
4. Stores **Kong service account credentials in Vault KV v2** so operators never export Kong URLs or tokens in shell environments.
5. Uses Go's **native SSH client** (`golang.org/x/crypto/ssh`) with zero runtime dependency on `/usr/bin/ssh` or `ssh-agent`.
6. Verifies node identity using **Vault SSH Host CA certificates** (with `known_hosts` fallback).
7. Embeds structured audit metadata (`ticket=<CHG>;user=<USER>;node=<NODE>`) in the certificate `key_id` for OpenTelemetry + Splunk correlation.

## Non-Goals
- Managing OpenShift Virtualization VMs via GitOps (only platform `MachineConfig` is managed declaratively).
- Calling back to Vault or the OpenShift API server from RHCOS nodes at SSH login time (`sshd` validates certificates locally).
- Storing user private keys on disk or in Vault KV v2.
- Committing Vault private keys, AppRole secrets, or Kong tokens to Git.

## Success Criteria
- Operators can SSH into any RHCOS node as `core` when the OpenShift API server is down using only `VAULT_ADDR` and Vault auth (`VAULT_TOKEN` or AppRole).
- Unapproved `CHG` tickets, mismatched CIs, or requests outside `[start_date, end_date]` fail closed before any SSH key is generated.
- Requested `--ttl` is automatically clamped to the remaining duration until the ServiceNow `end_date`.
- `sshd` logs on RHCOS nodes record `ticket=`, `user=`, `node=`, and certificate serial for Splunk alerting and dashboards.
- All unit tests pass (`go test -v -race ./...`) and the binary compiles statically (`CGO_ENABLED=0`) for Linux `amd64` and `arm64`.
