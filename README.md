<p align="center">
  <img src="docs/brand/shardion-lockup-dark.svg" alt="Shardion by ARLEON" width="380" />
</p>

# Shardion — Open-Core Threshold Cryptography & AI Agent Firewall

> **Let AI agents, developers, and treasury teams move fast — without ever giving any single device, browser, or prompt injection a master key.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/Cloud-shardion.com-b40718.svg)](https://shardion.com)

**Shardion** (by **ARLEON**) enforces deterministic spending, SQL, and execution guardrails across AI agents (MCP), crypto wallets, and CI/CD pipelines using **zero-dealer 2-of-3 PATS threshold cryptography** with offline-verifiable **Chaum-Pedersen DLEQ proofs** (mapped to **ISO/IEC 27001**, **ISO 42001**, **SOC 2**, **PCI-DSS v4.0 Req 3.6**, **EU DORA**, and **EU AI Act Art. 14**).

---

## Why Open-Core? ("Verify, Don't Trust")

Security buyers should **never** have to trust closed-source cryptography or client signers. This public repository contains the complete, auditable open-source cryptographic core, policy engine, client signers, CLI, and CI/CD gates under **Apache-2.0**:

| Component | Path | What It Does |
| :--- | :--- | :--- |
| **PATS Core (TypeScript)** | `packages/pats-core` | Zero-dealer 2-of-3 DKG, Chaum-Pedersen DLEQ proofs, proactive share refresh, offline compliance verifier, RFC-6238 TOTP |
| **PATS Core (Rust)** | `rust/pats-core-rs` | Byte-for-byte Rust cryptographic parity crate for native & hardware targets |
| **ESP32-S3 Hardware Signer** | `rust/esp32-safe-firmware` | Open-source air-gapped ESP32-S3 threshold hardware signer firmware blueprint |
| **Policy Enclave** | `packages/policy-enclave` | Deterministic non-LLM spend, tool, and daily cap evaluator (Share #2) |
| **Crypto Payments** | `packages/crypto-payments` | Keccak-256 EIP-55 EVM & BIP-173 Bech32 BTC address derivation, treasury policy & Stripe HMAC verification |
| **MCP Agent Sidecar** | `packages/mcp-sidecar` | Local MCP guardrails for Stripe, Postgres Write Gate (blocks DDL/SQLi), Crypto Send, and Deploy |
| **Transports** | `packages/transports` | Local BLE, WebSocket blind relay, LAN mDNS, and PIN-protected NFC backup share cards |
| **CLI & Quorum Gate** | `packages/cli` | `shardion exec -- <cmd>` quorum command wrapper, ceremony CLI & offline SOC2/ISO/DORA audit verifier |
| **Browser Extension (MV3)** | `apps/extension` | Chrome / Brave / Edge Manifest V3 EIP-6963 `window.ethereum` threshold wallet + PBKDF2/AES-256-GCM vault + 2FA |
| **CI/CD Quorum Gates** | `infra/ci/` | Drop-in **GitHub Actions** & **GitLab CI** cryptographic release gates |

> **Managed Cloud & Enterprise Self-Hosted:** The multi-tenant SaaS Governance Console, Amazon Cognito RBAC, WebAuthn Passkey Portal, Hosted Remote MCP (`https://api.shardion.net/mcp`), Enterprise ChatOps/SIEM Notifiers, and AWS KMS ES256 OIDC Step-Up server are hosted by ARLEON at **[https://shardion.com](https://shardion.com)** (with private Docker self-hosting available for air-gapped GitLab & VPC deployments).

---

## Quick Start (Build & Verify All Proofs Locally)

```bash
pnpm install
pnpm build
pnpm test
```

### Load the Chrome / Brave MV3 Extension
1. Open `chrome://extensions` (or `brave://extensions`)
2. Enable **Developer mode**
3. Click **Load unpacked** and select `apps/extension`

### Gate High-Risk CLI Commands (`shardion exec`)
```bash
export SHARDION_API_URL="https://api.shardion.net"
export SHARDION_API_TOKEN="<your-token>"
npx cg exec -- terraform apply
```

### Gate GitHub Actions / GitLab CI Releases
- GitHub Actions: see [`infra/ci/github-action/action.yml`](infra/ci/github-action/action.yml)
- GitLab CI (Cloud or Private GitLab): see [`infra/ci/gitlab-ci-shardion.yml`](infra/ci/gitlab-ci-shardion.yml)

---

## Security & License
- Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
- Security disclosures: **security@arleon.com.tr** — see [SECURITY.md](SECURITY.md).
