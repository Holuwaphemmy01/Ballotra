//! Phase 0 spike (b), off-chain half: sign a Ballotra pass with ML-DSA-87 in Rust,
//! using QoreChain's official `qorechain-pqc` crate (the same crate the backend will use).
//!
//! REAL: key generation and signing. SPIKE-ONLY: the three issuer keys are generated
//! fresh on every run and their secret keys are dropped at the end; nothing secret is written.
//!
//! Output (stdout, JSON): the 3 issuer public keys, the pass message, and signatures from
//! issuers #1 and #3 (2-of-3, issuer #2 deliberately absent), deterministic and hedged.

use qorechain_pqc::mldsa::ml_dsa_87 as dsa;
use rand::RngCore;
use serde_json::json;

const DOMAIN: &[u8] = b"BALLOTRA_PASS_V0"; // 16 bytes

/// Must equal Solidity: abi.encodePacked(DOMAIN, uint256(chainId), address(contract), bytes32(electionId), bytes32(passId))
fn pass_message(chain_id: u64, contract: [u8; 20], election_id: [u8; 32], pass_id: [u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 32 + 20 + 32 + 32);
    m.extend_from_slice(DOMAIN);
    let mut cid = [0u8; 32];
    cid[24..].copy_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(&cid);
    m.extend_from_slice(&contract);
    m.extend_from_slice(&election_id);
    m.extend_from_slice(&pass_id);
    m
}

fn main() {
    let chain_id: u64 = std::env::args().nth(1).map(|s| s.parse().expect("chain id")).unwrap_or(9800);
    // Spike-only placeholder for "the Ballotra contract address" (bound into the message).
    let mut contract = [0u8; 20];
    contract[18] = 0x0B;
    contract[19] = 0x0B;
    let mut election_id = [0u8; 32];
    election_id[..8].copy_from_slice(b"demo-001");
    let mut pass_id = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut pass_id); // a random pass id, as in the real design

    let t = std::time::Instant::now();
    let issuers: Vec<(Vec<u8>, Vec<u8>)> = (0..3).map(|_| dsa::keygen().expect("keygen")).collect();
    let keygen_ms = t.elapsed().as_secs_f64() * 1e3;

    let msg = pass_message(chain_id, contract, election_id, pass_id);
    let t = std::time::Instant::now();
    let sig_a = dsa::sign(&issuers[0].1, &msg).expect("sign");
    let sig_c = dsa::sign(&issuers[2].1, &msg).expect("sign");
    let sign_ms = t.elapsed().as_secs_f64() * 1e3 / 2.0;
    let sig_a_hedged = dsa::sign_hedged(&issuers[0].1, &msg).expect("sign");

    assert_eq!(issuers[0].0.len(), dsa::PUBLIC_KEY_LEN);
    assert_eq!(sig_a.len(), dsa::SIGNATURE_LEN);
    assert!(dsa::verify(&issuers[0].0, &msg, &sig_a), "local verify a");
    assert!(dsa::verify(&issuers[2].0, &msg, &sig_c), "local verify c");
    assert!(dsa::verify(&issuers[0].0, &msg, &sig_a_hedged), "local verify hedged");
    assert!(!dsa::verify(&issuers[1].0, &msg, &sig_a), "wrong key must fail");

    let out = json!({
        "impl": format!("rust qorechain-pqc {}", qorechain_pqc::VERSION),
        "chainId": chain_id,
        "contract": format!("0x{}", hex::encode(contract)),
        "electionId": format!("0x{}", hex::encode(election_id)),
        "passId": format!("0x{}", hex::encode(pass_id)),
        "message": format!("0x{}", hex::encode(&msg)),
        "issuerPubkeys": issuers.iter().map(|(pk, _)| format!("0x{}", hex::encode(pk))).collect::<Vec<_>>(),
        "signatures": {
            "issuer1": format!("0x{}", hex::encode(&sig_a)),
            "issuer3": format!("0x{}", hex::encode(&sig_c)),
            "issuer1_hedged": format!("0x{}", hex::encode(&sig_a_hedged)),
        },
        "sizes": { "pubkey": issuers[0].0.len(), "signature": sig_a.len(), "message": msg.len() },
        "timing_ms": { "keygen_x3": keygen_ms, "sign_avg": sign_ms },
    });
    // Secret keys go out of scope here and are never printed or written.
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
