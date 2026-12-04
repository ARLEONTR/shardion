# Shardion Post-Quantum Cryptography (PQC) Architecture — NIST FIPS 203 / 204 / 205

Shardion implements **Three-Assumption Defense-in-Depth** so that no single mathematical breakthrough—whether against elliptic curves (Shor’s algorithm) or structured lattices—can compromise customer custody or long-lived compliance records.

## 1. Cryptographic Matrix

| Security Layer | Classical Primitive | NIST Post-Quantum Primitive | Assumption Family |
| :--- | :--- | :--- | :--- |
| **Ceremony Share Transport (`ceremony.ts`)** | P-256 J-PAKE | **ML-KEM-1024 (NIST FIPS 203)** + HKDF-SHA-384 | Elliptic Curve + Module-LWE Lattice |
| **2-of-3 Quorum Authorization (`pqc.ts`)** | P-256 Chaum-Pedersen DLEQ | **ML-DSA-65 (NIST FIPS 204)** 2-of-3 Multi-Sig Quorum | Elliptic Curve + Module-SIS/LWE Lattice |
| **Compliance Certificates (`audit.ts`)** | SHA-256 + DLEQ | **ML-DSA-65 (FIPS 204)** + **SLH-DSA-SHA2-128f (FIPS 205)** + SHA-384 | Lattice + **Pure Hash-Based (Zero Lattice / Zero ECC)** |
| **Threshold Vaulting (`pqc.ts`)** | AES-256-GCM | **Information-Theoretic Shamir GF(2^8)** + AES-256-GCM + SHA-384 | **Unconditional (Information-Theoretic)** + Symmetric |
| **Enterprise OIDC Step-Up (`oidc-stepup`)** | AWS KMS ES256 (P-256) | **AWS KMS `ML_DSA_65`** + `/.well-known/pqc-keys.json` | Elliptic Curve + FIPS 204 Lattice |
| **On-Chain EVM Custody (`crypto-payments`)** | EIP-55 secp256k1 | **ERC-4337 v0.7 PQ Smart Account** (bound to 2-of-3 ML-DSA-65 UserOp) | FIPS 204 Lattice |

## 2. Hardware & Transport Sizing Notes
- **HTTPS / WSS / BLE (`ble-local.ts`):** Handles ML-KEM-1024 (1,568 B) and ML-DSA-65 (3,309 B) natively via MTU chunking.
- **Air-Gapped QR (`qr-airgap.ts`):** Uses animated multi-frame QR chunks for ML-KEM-1024 / ML-DSA-65 payloads.
- **Physical NFC Cards:** Legacy NTAG215 (504 B) fits classical P-256 shares; full post-quantum ML-DSA-65 key material requires **NTAG 424 DNA / MIFARE DESFire EV3 (4–8 KiB)**.
- **Rust & ESP32-S3 (`rust/pats-core-rs`, `rust/esp32-safe-firmware`):** Maps cleanly to RustCrypto `ml-kem`, `ml-dsa`, and `slh-dsa` (`no_std` compatible; ~140 KiB RAM footprint on ESP32-S3 for ML-KEM-768 / ML-DSA-65).
