use std::io::{self, Read};
use serde::Deserialize;
use pats_core_rs::{DleqProof, PartialUnlock, PhysicalLockVerifier};

#[derive(Deserialize)]
struct InputPublicShare {
    participant_id: String,
    index: u32,
    public_share_hex: String,
}

#[derive(Deserialize)]
struct InputDleq {
    r1_hex: String,
    r2_hex: String,
    s_hex: String,
}

#[derive(Deserialize)]
struct InputPartial {
    participant_id: String,
    index: u32,
    partial_point_hex: String,
    dleq_proof: InputDleq,
}

#[derive(Deserialize)]
struct VerifyPacketInput {
    coffer_id: String,
    threshold: usize,
    action_id: String,
    action_hash: String,
    public_shares: Vec<InputPublicShare>,
    partials: Vec<InputPartial>,
}

/// Cross-language parity verifier binary:
/// Reads a TypeScript-generated CofferGuard PATS DLEQ unlock packet from stdin,
/// verifies all Chaum-Pedersen DLEQ proofs in Rust on P-256, and prints the combined
/// threshold token `sigma = s * U` as JSON.
fn main() {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw).expect("read stdin");
    let input: VerifyPacketInput = serde_json::from_str(&raw).expect("valid JSON input");

    let pub_list: Vec<(String, u32, String)> = input
        .public_shares
        .into_iter()
        .map(|s| (s.participant_id, s.index, s.public_share_hex))
        .collect();

    let mut verifier = PhysicalLockVerifier::new(input.coffer_id.clone(), input.threshold, &pub_list)
        .expect("init verifier");

    let partials: Vec<PartialUnlock> = input
        .partials
        .into_iter()
        .map(|p| PartialUnlock {
            participant_id: p.participant_id,
            index: p.index,
            partial_point_hex: p.partial_point_hex,
            dleq_proof: DleqProof {
                r1_hex: p.dleq_proof.r1_hex,
                r2_hex: p.dleq_proof.r2_hex,
                s_hex: p.dleq_proof.s_hex,
            },
        })
        .collect();

    let res = verifier
        .verify_action_unlock(&input.action_id, &input.action_hash, &partials)
        .expect("Rust DLEQ verification failed");

    println!(
        "{{\"unlocked\":{},\"combined_token_hex\":\"{}\",\"approvers\":{}}}",
        res.unlocked,
        res.combined_token_hex,
        serde_json::to_string(&res.approvers).unwrap()
    );
}
