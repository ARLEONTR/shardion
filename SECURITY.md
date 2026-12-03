# Security Policy — Shardion by ARLEON

## Zero-Trust Invariants
- **No single key anywhere:** Shardion uses 2-of-3 PATS (Private Authenticated Threshold Signatures, NIST P-256) with Chaum-Pedersen DLEQ proofs so no single machine, browser, AI agent, or cloud server ever holds a complete key.
- **Verify, don't trust:** All cryptographic primitives (`packages/pats-core`, `rust/pats-core-rs`, `rust/esp32-safe-firmware`), the deterministic policy engine (`packages/policy-enclave`), offline compliance audit verifier (`packages/cli`), and browser wallet extension (`apps/extension`) are open source under Apache-2.0 for public auditability.
- **Fail-closed defaults:** Expired intents, tampered DLEQ proofs, duplicate Lagrange indices, destructive SQL statements, and frozen states are rejected deterministically.

## Reporting a Vulnerability
Please report security findings responsibly to **security@arleon.com.tr** rather than opening a public GitHub issue. We acknowledge reports within 24 hours.
