//! CofferGuard PATS Embedded Verifier (`pats-core-rs`)
//!
//! Wire-compatible with `@cofferguard/pats-core` (TypeScript) over NIST P-256.
//! Designed for ARM Cortex-M / ESP32-S3 smart safes, server-rack locks, and
//! offline dual-control hardware enclosures with zero PKI and zero internet dependency.

use std::collections::{BTreeMap, HashSet};
use p256::elliptic_curve::group::GroupEncoding;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, Group, PrimeField};
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DleqProof {
    pub r1_hex: String,
    pub r2_hex: String,
    pub s_hex: String,
}

#[derive(Debug, Clone)]
pub struct PartialUnlock {
    pub participant_id: String,
    pub index: u32,
    pub partial_point_hex: String,
    pub dleq_proof: DleqProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockUnlockResult {
    pub unlocked: bool,
    pub combined_token_hex: String,
    pub approvers: Vec<String>,
    pub challenge_nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    InvalidPoint,
    InvalidScalar,
    UnknownParticipant(String),
    DleqVerificationFailed(String),
    InsufficientQuorum { needed: usize, got: usize },
    ReplayDetected,
}

pub fn point_to_hex(pt: &ProjectivePoint) -> Result<String, LockError> {
    if bool::from(pt.is_identity()) {
        return Err(LockError::InvalidPoint);
    }
    let encoded = pt.to_affine().to_encoded_point(true);
    Ok(hex::encode(encoded.as_bytes()))
}

pub fn hex_to_point(s: &str) -> Result<ProjectivePoint, LockError> {
    let bytes = hex::decode(s).map_err(|_| LockError::InvalidPoint)?;
    let encoded = EncodedPoint::from_bytes(&bytes).map_err(|_| LockError::InvalidPoint)?;
    let affine_opt = AffinePoint::from_encoded_point(&encoded);
    if bool::from(affine_opt.is_none()) {
        return Err(LockError::InvalidPoint);
    }
    let pt = ProjectivePoint::from(affine_opt.unwrap());
    if bool::from(pt.is_identity()) {
        return Err(LockError::InvalidPoint);
    }
    Ok(pt)
}

pub fn hex_to_scalar(s: &str) -> Result<Scalar, LockError> {
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() || clean.len() > 64 {
        return Err(LockError::InvalidScalar);
    }
    let padded = format!("{:0>64}", clean);
    let bytes = hex::decode(padded).map_err(|_| LockError::InvalidScalar)?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    let opt = Scalar::from_repr(arr.into());
    if bool::from(opt.is_none()) {
        return Err(LockError::InvalidScalar);
    }
    Ok(opt.unwrap())
}

pub fn scalar_to_hex(s: &Scalar) -> String {
    hex::encode(s.to_bytes())
}

/// Wire-compatible with TypeScript `hashToScalar(...parts)` in `packages/pats-core/src/curves.ts`.
pub fn hash_to_scalar(parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update((p.len() as u32).to_be_bytes());
        hasher.update(p);
    }
    let h1 = hasher.finalize();

    let mut hasher2 = Sha256::new();
    hasher2.update(b"pats-h2s-ext");
    hasher2.update(h1);
    let h2 = hasher2.finalize();

    // Reduce 512-bit wide digest (h1 || h2) mod (q - 1) + 1 using big-endian 256-bit halves
    let hi = U256::from_be_slice(&h1);
    let lo = U256::from_be_slice(&h2);
    // Compute (hi * 2^256 + lo) mod q via Scalar::reduce
    let two_256_mod_q = {
        // 2^256 mod q = -q mod 2^256; compute via two doublings of 2^255 or direct reduction
        let max_u256 = U256::MAX;
        Scalar::reduce(max_u256) + Scalar::ONE
    };
    let reduced = Scalar::reduce(hi) * two_256_mod_q + Scalar::reduce(lo);
    if bool::from(reduced.is_zero()) {
        Scalar::ONE
    } else {
        reduced
    }
}

/// Wire-compatible try-and-increment hash-to-curve on P-256 matching `hashToPoint`.
pub fn hash_to_point(domain: &[u8], data: &[u8]) -> Result<ProjectivePoint, LockError> {
    for counter in 0u8..=255 {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update([counter]);
        hasher.update(data);
        let digest = hasher.finalize();

        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        compressed[1..].copy_from_slice(&digest);

        if let Ok(ep) = EncodedPoint::from_bytes(compressed) {
            let affine = AffinePoint::from_encoded_point(&ep);
            if bool::from(affine.is_some()) {
                let pt = ProjectivePoint::from(affine.unwrap());
                if !bool::from(pt.is_identity()) {
                    return Ok(pt);
                }
            }
        }
    }
    Err(LockError::InvalidPoint)
}

pub fn lagrange_coefficient(index: u32, all_indices: &[u32]) -> Scalar {
    let xi = Scalar::from(index as u64);
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    for &j in all_indices {
        if j == index {
            continue;
        }
        let xj = Scalar::from(j as u64);
        num *= -xj;
        den *= xi - xj;
    }
    let den_inv = den.invert().expect("distinct indices are invertible");
    num * den_inv
}

pub fn prove_dleq_deterministic(
    secret: Scalar,
    y_pt: &ProjectivePoint,
    u_pt: &ProjectivePoint,
    p_pt: &ProjectivePoint,
    context: &str,
    nonce_k: Scalar,
) -> Result<DleqProof, LockError> {
    let g = ProjectivePoint::GENERATOR;
    let r1 = g * nonce_k;
    let r2 = *u_pt * nonce_k;

    let g_hex = point_to_hex(&g)?;
    let y_hex = point_to_hex(y_pt)?;
    let u_hex = point_to_hex(u_pt)?;
    let p_hex = point_to_hex(p_pt)?;
    let r1_hex = point_to_hex(&r1)?;
    let r2_hex = point_to_hex(&r2)?;

    let c = hash_to_scalar(&[
        b"pats-zkp-dleq-v1",
        g_hex.as_bytes(),
        y_hex.as_bytes(),
        u_hex.as_bytes(),
        p_hex.as_bytes(),
        r1_hex.as_bytes(),
        r2_hex.as_bytes(),
        context.as_bytes(),
    ]);
    let s = nonce_k + c * secret;
    Ok(DleqProof {
        r1_hex,
        r2_hex,
        s_hex: scalar_to_hex(&s),
    })
}

pub fn verify_dleq(
    y_pt: &ProjectivePoint,
    u_pt: &ProjectivePoint,
    p_pt: &ProjectivePoint,
    proof: &DleqProof,
    context: &str,
) -> bool {
    let Ok(r1) = hex_to_point(&proof.r1_hex) else { return false };
    let Ok(r2) = hex_to_point(&proof.r2_hex) else { return false };
    let Ok(s) = hex_to_scalar(&proof.s_hex) else { return false };
    if bool::from(s.is_zero()) {
        return false;
    }
    let g = ProjectivePoint::GENERATOR;
    let (Ok(g_hex), Ok(y_hex), Ok(u_hex), Ok(p_hex)) = (
        point_to_hex(&g),
        point_to_hex(y_pt),
        point_to_hex(u_pt),
        point_to_hex(p_pt),
    ) else {
        return false;
    };

    let c = hash_to_scalar(&[
        b"pats-zkp-dleq-v1",
        g_hex.as_bytes(),
        y_hex.as_bytes(),
        u_hex.as_bytes(),
        p_hex.as_bytes(),
        proof.r1_hex.as_bytes(),
        proof.r2_hex.as_bytes(),
        context.as_bytes(),
    ]);

    let lhs1 = g * s;
    let rhs1 = r1 + (*y_pt * c);
    let lhs2 = *u_pt * s;
    let rhs2 = r2 + (*p_pt * c);

    lhs1.to_bytes() == rhs1.to_bytes() && lhs2.to_bytes() == rhs2.to_bytes()
}

/// Embedded Physical Smart-Lock Controller (Stage 2 BLE / NFC OEM Verifier).
/// Holds ZERO secret shares — only the group's public verification keys Y_1..Y_n.
pub struct PhysicalLockVerifier {
    pub coffer_id: String,
    pub threshold: usize,
    pub public_shares: BTreeMap<String, (u32, ProjectivePoint)>,
    used_nonces: HashSet<String>,
    pub audit_log: Vec<LockUnlockResult>,
}

impl PhysicalLockVerifier {
    pub fn new(
        coffer_id: String,
        threshold: usize,
        public_shares_hex: &[(String, u32, String)],
    ) -> Result<Self, LockError> {
        let mut map = BTreeMap::new();
        for (id, idx, pub_hex) in public_shares_hex {
            map.insert(id.clone(), (*idx, hex_to_point(pub_hex)?));
        }
        Ok(Self {
            coffer_id,
            threshold,
            public_shares: map,
            used_nonces: HashSet::new(),
            audit_log: Vec::new(),
        })
    }

    /// Verifies >= t offline BLE/NFC partial DLEQ proofs against a single-use lock nonce
    /// and actuates the lock without ever reconstructing or learning the master key.
    pub fn verify_and_unlock(
        &mut self,
        challenge_nonce: &str,
        partials: &[PartialUnlock],
    ) -> Result<LockUnlockResult, LockError> {
        self.verify_with_context(challenge_nonce, challenge_nonce, None, partials)
    }

    /// Cross-language ActionIntent verifier matching `@cofferguard/pats-core`'s exact
    /// context string `{cofferId}|{actionId}|{actionHash}|{participantId}`.
    pub fn verify_action_unlock(
        &mut self,
        action_id: &str,
        action_hash: &str,
        partials: &[PartialUnlock],
    ) -> Result<LockUnlockResult, LockError> {
        self.verify_with_context(action_id, action_hash, Some(action_id), partials)
    }

    fn verify_with_context(
        &mut self,
        replay_key: &str,
        action_hash: &str,
        action_id_opt: Option<&str>,
        partials: &[PartialUnlock],
    ) -> Result<LockUnlockResult, LockError> {
        if self.used_nonces.contains(replay_key) {
            return Err(LockError::ReplayDetected);
        }

        let u_pt = hash_to_point(
            b"cofferguard-pats-action-v1",
            format!("{}|{}", self.coffer_id, action_hash).as_bytes(),
        )?;

        let mut verified: BTreeMap<u32, (String, ProjectivePoint)> = BTreeMap::new();
        for p in partials {
            let Some((expected_idx, y_pt)) = self.public_shares.get(&p.participant_id) else {
                return Err(LockError::UnknownParticipant(p.participant_id.clone()));
            };
            if *expected_idx != p.index {
                return Err(LockError::UnknownParticipant(p.participant_id.clone()));
            }
            let p_pt = hex_to_point(&p.partial_point_hex)?;
            let ctx = match action_id_opt {
                Some(aid) => format!("{}|{}|{}|{}", self.coffer_id, aid, action_hash, p.participant_id),
                None => format!("{}|{}|{}", self.coffer_id, action_hash, p.participant_id),
            };
            if !verify_dleq(y_pt, &u_pt, &p_pt, &p.dleq_proof, &ctx) {
                return Err(LockError::DleqVerificationFailed(p.participant_id.clone()));
            }
            verified.insert(p.index, (p.participant_id.clone(), p_pt));
        }

        if verified.len() < self.threshold {
            return Err(LockError::InsufficientQuorum {
                needed: self.threshold,
                got: verified.len(),
            });
        }

        let selected: Vec<(u32, String, ProjectivePoint)> = verified
            .into_iter()
            .take(self.threshold)
            .map(|(idx, (id, pt))| (idx, id, pt))
            .collect();
        let indices: Vec<u32> = selected.iter().map(|(idx, _, _)| *idx).collect();

        let mut combined = ProjectivePoint::IDENTITY;
        for (idx, _, pt) in &selected {
            let lambda = lagrange_coefficient(*idx, &indices);
            combined += *pt * lambda;
        }

        let combined_token_hex = point_to_hex(&combined)?;
        self.used_nonces.insert(replay_key.to_string());

        let result = LockUnlockResult {
            unlocked: true,
            combined_token_hex,
            approvers: selected.into_iter().map(|(_, id, _)| id).collect(),
            challenge_nonce: replay_key.to_string(),
        };
        self.audit_log.push(result.clone());
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_ble_lock_verifies_2of3_quorum_and_blocks_replay_and_forgery() {
        // Polynomial f(x) = s + a1 * x (threshold = 2, n = 3)
        let s = Scalar::from(123456789u64);
        let a1 = Scalar::from(987654321u64);
        let share_1 = s + a1 * Scalar::from(1u64);
        let share_2 = s + a1 * Scalar::from(2u64);
        let share_3 = s + a1 * Scalar::from(3u64);

        let g = ProjectivePoint::GENERATOR;
        let y1 = g * share_1;
        let y2 = g * share_2;
        let y3 = g * share_3;

        let coffer_id = "safe-vault-ankara-01".to_string();
        let mut lock = PhysicalLockVerifier::new(
            coffer_id.clone(),
            2,
            &[
                ("operator".into(), 1, point_to_hex(&y1).unwrap()),
                ("supervisor".into(), 2, point_to_hex(&y2).unwrap()),
                ("auditor".into(), 3, point_to_hex(&y3).unwrap()),
            ],
        )
        .unwrap();

        let nonce = "ble-nonce-998877";
        let u = hash_to_point(
            b"cofferguard-pats-action-v1",
            format!("{}|{}", coffer_id, nonce).as_bytes(),
        )
        .unwrap();

        let make_partial = |id: &str, idx: u32, sh: Scalar, y: &ProjectivePoint, k: u64| {
            let p_pt = u * sh;
            let ctx = format!("{}|{}|{}", coffer_id, nonce, id);
            PartialUnlock {
                participant_id: id.into(),
                index: idx,
                partial_point_hex: point_to_hex(&p_pt).unwrap(),
                dleq_proof: prove_dleq_deterministic(sh, y, &u, &p_pt, &ctx, Scalar::from(k)).unwrap(),
            }
        };

        let p1 = make_partial("operator", 1, share_1, &y1, 777);
        let p2 = make_partial("supervisor", 2, share_2, &y2, 888);
        let p3 = make_partial("auditor", 3, share_3, &y3, 999);

        // 1-of-3 must fail
        assert_eq!(
            lock.verify_and_unlock(nonce, &[p1.clone()]),
            Err(LockError::InsufficientQuorum { needed: 2, got: 1 })
        );

        // Tampered proof must fail
        let mut bad_p2 = p2.clone();
        bad_p2.dleq_proof.s_hex = scalar_to_hex(&Scalar::from(42u64));
        assert_eq!(
            lock.verify_and_unlock(nonce, &[p1.clone(), bad_p2]),
            Err(LockError::DleqVerificationFailed("supervisor".into()))
        );

        // Valid 2-of-3 (operator + auditor) unlocks lock & matches exact s * U!
        let res = lock.verify_and_unlock(nonce, &[p1.clone(), p3]).unwrap();
        assert!(res.unlocked);
        assert_eq!(res.approvers, vec!["operator", "auditor"]);
        assert_eq!(res.combined_token_hex, point_to_hex(&(u * s)).unwrap());

        // Replaying the exact same BLE packet against the consumed nonce is blocked!
        assert_eq!(
            lock.verify_and_unlock(nonce, &[p1, p2]),
            Err(LockError::ReplayDetected)
        );
        assert_eq!(lock.audit_log.len(), 1);
    }
}
