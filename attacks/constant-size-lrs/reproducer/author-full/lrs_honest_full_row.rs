use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use lrs_v2::constants::*;
use lrs_v2::lrs::setup;
use lrs_v2::lrs::sign;
use lrs_v2::lrs::verify;
use lrs_v2::lrs::{CircDescriptor, SignTime, VerifyTime};
use serde_json::Value;
use std::env;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::str::FromStr;
use std::time::Instant;

const N: usize = 1024;
const HONEST_MESSAGE: &str = "ePrintAudit/lrs-independent-20261130/honest-diagnostic-message-v1";

fn load_kgo_pool(path: &str) -> Vec<Fr> {
    let raw = fs::read_to_string(path).expect("failed to read KGO pool JSON");
    let doc: Value = serde_json::from_str(&raw).expect("invalid KGO pool JSON");
    let rows = doc["ring"].as_array().expect("missing ring array");
    assert_eq!(rows.len(), N, "full profile requires 1,024 KGO values");
    rows.iter()
        .map(|row| {
            Fr::from_str(row["phi"].as_str().expect("missing phi string"))
                .expect("invalid phi field element")
        })
        .collect()
}

fn main() {
    let started = Instant::now();
    let input = env::args()
        .nth(1)
        .expect("usage: lrs_honest_full_row PUBLIC_KGO_POOL_JSON");
    let public_pool = load_kgo_pool(&input);

    let circ_desc = CircDescriptor {
        num_pub_io: NUM_PUB_IO_LRS_SE,
        num_commit_witness: NUM_COMMIT_WITNESS_LRS_SE,
        ioputs_name: IOPUTS_NAME_LRS_SE.iter().map(|s| s.to_string()).collect(),
        path_prefix: PATH_PREFIX_LRS_SE.to_string(),
        circuit_name: CIRCUIT_NAME_LRS_SE.to_string(),
    };
    let (lrs_pvkey, circuit) = setup::setup::<Bn254>("128".to_string(), N, &circ_desc);
    let phi_star = circuit.commit_witness[0];

    let mut honest_ring = Vec::with_capacity(N + 1);
    honest_ring.push(Fr::from(0_u64));
    honest_ring.extend_from_slice(&public_pool);
    honest_ring[1] = phi_star;

    let mut sign_time = SignTime::new();
    let signature = sign::sign::<Bn254>(
        &lrs_pvkey,
        &circuit,
        &honest_ring,
        HONEST_MESSAGE,
        &mut sign_time,
    );
    let accepted = catch_unwind(AssertUnwindSafe(|| {
        let mut verify_time = VerifyTime::new();
        verify::verify::<Bn254>(
            &lrs_pvkey,
            &honest_ring,
            HONEST_MESSAGE,
            &signature,
            &mut verify_time,
        )
    }))
    .unwrap_or(false);

    println!("========================================");
    println!(
        "HONEST_FULL_ROW_BASELINE={}",
        if accepted { "PASS" } else { "FAIL" }
    );
    println!("TARGET_COMMIT=b312e41b069857209eb680c156692bb5d2b456b4");
    println!("PROFILE=BN254_n1024_m1024");
    println!("DIAGNOSTIC_SIGN_INVOCATIONS=1");
    println!("SIGNATURE_OBJECT_EXPORTED=false");
    println!("HONEST_FULL_ROW_ACCEPT={accepted}");
    println!("TOTAL_SECONDS={:.6}", started.elapsed().as_secs_f64());
    println!("========================================");
    assert!(accepted, "unchanged honest full-row stack rejected");
}
