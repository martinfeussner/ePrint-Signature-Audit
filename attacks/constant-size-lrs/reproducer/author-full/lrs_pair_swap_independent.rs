use ark_bn254::{Bn254, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup, Group, VariableBaseMSM};
use ark_ff::{BigInteger, Field, One, PrimeField, UniformRand, Zero};
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use lrs_v2::cc;
use lrs_v2::cc::helpers::hash_to_field;
use lrs_v2::constants::*;
use lrs_v2::link::{PESubspaceSnark, SubspaceSnark};
use lrs_v2::lrs::setup;
use lrs_v2::lrs::verify;
use lrs_v2::lrs::{CircDescriptor, Signature, VerifyTime};
use lrs_v2::sma::{SmaComm, SmaProof};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::str::FromStr;
use std::time::Instant;

const N: usize = 1024;
const PAIR_COUNT: usize = 254;
const MESSAGE: &str = "ePrintAudit/lrs-independent-20261130/fresh-attack-message-v1";
const CHANGED_MESSAGE: &str = "ePrintAudit/lrs-independent-20261130/changed-attack-message-v1";

fn msm_g1(bases: &[G1Affine], scalars: &[Fr]) -> G1Projective {
    assert!(bases.len() >= scalars.len());
    let reprs = scalars
        .iter()
        .map(|value| value.into_bigint())
        .collect::<Vec<_>>();
    G1Projective::msm_bigint(&bases[..scalars.len()], &reprs)
}

fn msm_g2(bases: &[G2Affine], scalars: &[Fr]) -> G2Projective {
    assert!(bases.len() >= scalars.len());
    let reprs = scalars
        .iter()
        .map(|value| value.into_bigint())
        .collect::<Vec<_>>();
    G2Projective::msm_bigint(&bases[..scalars.len()], &reprs)
}

fn powers(base: Fr, max_degree: usize) -> Vec<Fr> {
    let mut output = Vec::with_capacity(max_degree + 1);
    output.push(Fr::one());
    for index in 1..=max_degree {
        output.push(output[index - 1] * base);
    }
    output
}

fn poly_add_scaled(destination: &mut Vec<Fr>, source: &[Fr], scale: Fr) {
    if destination.len() < source.len() {
        destination.resize(source.len(), Fr::zero());
    }
    for (left, right) in destination.iter_mut().zip(source.iter()) {
        *left += *right * scale;
    }
}

fn poly_scale(source: &[Fr], scale: Fr) -> Vec<Fr> {
    source.iter().map(|value| *value * scale).collect()
}

fn poly_mul(left: &[Fr], right: &[Fr]) -> Vec<Fr> {
    let mut output = vec![Fr::zero(); left.len() + right.len() - 1];
    for (left_index, left_value) in left.iter().enumerate() {
        if left_value.is_zero() {
            continue;
        }
        for (right_index, right_value) in right.iter().enumerate() {
            if !right_value.is_zero() {
                output[left_index + right_index] += *left_value * *right_value;
            }
        }
    }
    output
}

fn poly_eval(poly: &[Fr], point: Fr) -> Fr {
    poly.iter()
        .rev()
        .fold(Fr::zero(), |accumulator, coefficient| {
            accumulator * point + coefficient
        })
}

fn quotient_at(poly: &[Fr], point: Fr) -> (Vec<Fr>, Fr) {
    assert!(poly.len() >= 2);
    let value = poly_eval(poly, point);
    let degree = poly.len() - 1;
    let mut quotient = vec![Fr::zero(); degree];
    let mut carry = poly[degree];
    quotient[degree - 1] = carry;
    for index in (1..degree).rev() {
        carry = poly[index] + point * carry;
        quotient[index - 1] = carry;
    }
    assert_eq!(poly[0] - value + point * quotient[0], Fr::zero());
    (quotient, value)
}

fn load_kgo_pool(path: &str) -> Vec<Fr> {
    let raw = fs::read_to_string(path).expect("failed to read KGO pool JSON");
    let document: Value = serde_json::from_str(&raw).expect("invalid KGO pool JSON");
    let rows = document["ring"].as_array().expect("missing ring array");
    assert_eq!(rows.len(), N, "full profile requires 1,024 KGO values");
    rows.iter()
        .map(|row| {
            Fr::from_str(row["phi"].as_str().expect("missing phi string"))
                .expect("invalid phi field element")
        })
        .collect()
}

fn multiset_fingerprint(values: &[Fr]) -> Vec<<Fr as PrimeField>::BigInt> {
    let mut output = values
        .iter()
        .map(|value| value.into_bigint())
        .collect::<Vec<_>>();
    output.sort();
    output
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn serialize_compressed<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes).unwrap();
    bytes
}

fn field_vector_sha256(values: &[Fr]) -> String {
    let mut bytes = Vec::new();
    for value in values {
        value.serialize_compressed(&mut bytes).unwrap();
    }
    sha256_hex(&bytes)
}

struct ProofInventory {
    sma_bytes: usize,
    cc_bytes: usize,
    link_bytes: usize,
    typed_signature_bytes: usize,
    typed_signature_sha256: String,
}

fn proof_inventory(signature: &Signature<Bn254>) -> ProofInventory {
    let sma = serialize_compressed(&signature.sma_proof);
    let cc = serialize_compressed(&signature.cc_proof);
    let mut link = Vec::new();
    for element in &signature.link_proof {
        element.serialize_compressed(&mut link).unwrap();
    }
    let mut typed = serialize_compressed(&signature.sma_comm);
    typed.extend_from_slice(&sma);
    typed.extend_from_slice(&cc);
    typed.extend_from_slice(&link);
    for element in &signature.instance {
        element.serialize_compressed(&mut typed).unwrap();
    }
    ProofInventory {
        sma_bytes: sma.len(),
        cc_bytes: cc.len(),
        link_bytes: link.len(),
        typed_signature_bytes: typed.len(),
        typed_signature_sha256: sha256_hex(&typed),
    }
}

struct AttackBuild {
    ring: Vec<Fr>,
    signature: Signature<Bn254>,
    swap_count: usize,
    support_size: usize,
    nonbinary_support_size: usize,
    baseline_missing: Fr,
    accepted_missing: Fr,
    phi_star: Fr,
}

fn build_attack(
    lrs_pvkey: &lrs_v2::lrs::LrsPVKey<Bn254>,
    circuit: &lrs_v2::lrs::lrs_circ::LRSCirc<Fr>,
    public_pool: &[Fr],
) -> AttackBuild {
    assert_eq!(public_pool.len(), N);
    let phi_star = circuit.commit_witness[0];
    assert!(
        !public_pool.contains(&phi_star),
        "attacker-owned outside key is already in KGO pool"
    );

    let mut unique = multiset_fingerprint(public_pool);
    unique.dedup();
    assert_eq!(unique.len(), N, "KGO pool contains duplicate field values");

    let mut rng = StdRng::seed_from_u64(0x494e445f4c525332);
    let (cc_proof, mut committed_witness, cc_randomness) =
        cc::create_random_proof(circuit.clone(), &lrs_pvkey.crs_cc.pk, &mut rng)
            .expect("ccGro16 proof construction failed");
    assert_eq!(committed_witness, vec![phi_star]);

    let crs = &lrs_pvkey.crs_sma;
    assert_eq!(crs.ring_size_max, N);
    assert!(
        crs.crs_g1s[N + 1].is_zero(),
        "expected omitted degree-(n+1) G1 power"
    );

    // Zero-based public layout: b_(2j)=2^j/(a_j-c_j), b_(2j+1)=0.
    // The author polynomial vectors reserve index zero, hence the +1 below.
    let mut b = vec![Fr::zero(); N + 1];
    let mut two_power = Fr::one();
    for pair in 0..PAIR_COUNT {
        let nonzero_index = 1 + 2 * pair;
        let zero_index = nonzero_index + 1;
        let difference = public_pool[nonzero_index - 1] - public_pool[zero_index - 1];
        assert!(!difference.is_zero(), "pair collision");
        b[nonzero_index] = two_power * difference.inverse().unwrap();
        assert!(b[zero_index].is_zero());
        two_power.double_in_place();
    }

    let r = Fr::rand(&mut rng);
    let r_b = Fr::rand(&mut rng);
    let r_s = Fr::rand(&mut rng);

    let c_g1 = G1Projective::generator() * r + G1Projective::from(crs.crs_g1s[1]) * phi_star;
    let mut b_poly = b.clone();
    b_poly[0] = r_b;
    let c_b_g2 = msm_g2(&crs.crs_g2s, &b_poly);
    let sma_comm = SmaComm::<Bn254> {
        c_g1,
        c_b_g2,
        r,
        r_b,
    };

    let mut common_bytes = Vec::new();
    common_bytes.extend_from_slice(MESSAGE.as_bytes());
    sma_comm
        .c_g1
        .serialize_compressed(&mut common_bytes)
        .unwrap();
    sma_comm
        .c_b_g2
        .serialize_compressed(&mut common_bytes)
        .unwrap();
    let s = hash_to_field::<Bn254>(common_bytes.clone());
    let s_powers = powers(s, N);

    let mut s_poly = vec![Fr::zero(); N + 1];
    s_poly[0] = r_s;
    for index in 1..=N {
        s_poly[N + 1 - index] += s_powers[index] * b[index];
    }
    let c_s_g1 = msm_g1(&crs.crs_g1s, &s_poly);
    c_s_g1.serialize_compressed(&mut common_bytes).unwrap();

    let t = hash_to_field::<Bn254>(common_bytes.clone());
    let u = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&N.to_le_bytes());
        bytes
    });
    let t_powers = powers(t, N);
    let u_powers = powers(u, N);

    let delta_eq = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&1_i32.to_le_bytes());
        bytes
    });
    let delta_b = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        s.serialize_compressed(&mut bytes).unwrap();
        bytes
    });
    let delta_o = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&3_i32.to_le_bytes());
        bytes
    });
    let delta_d2 = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&4_i32.to_le_bytes());
        bytes
    });
    let delta_d1 = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&5_i32.to_le_bytes());
        bytes
    });
    let delta_phi = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        bytes.extend_from_slice(&6_i32.to_le_bytes());
        bytes
    });
    assert!(!delta_phi.is_zero(), "retry required: delta_phi is zero");

    let mut e_b = Fr::zero();
    let mut e_o = -Fr::one();
    let mut baseline_weighted = Fr::zero();
    for index in 1..=N {
        e_b += s_powers[index] * b[index] * (b[index] - Fr::one());
        e_o += b[index];
        baseline_weighted += b[index] * public_pool[index - 1];
    }
    let target_weighted = phi_star - (delta_b * e_b + delta_o * e_o) * delta_phi.inverse().unwrap();
    let orientation_residue = baseline_weighted - target_weighted;
    let orientation_bits = orientation_residue.into_bigint();

    let mut ring_values = public_pool.to_vec();
    let mut swap_count = 0;
    for pair in 0..PAIR_COUNT {
        if orientation_bits.get_bit(pair) {
            ring_values.swap(2 * pair, 2 * pair + 1);
            swap_count += 1;
        }
    }
    assert_eq!(
        multiset_fingerprint(&ring_values),
        multiset_fingerprint(public_pool),
        "terminal ring is not an exact KGO permutation"
    );
    assert!(!ring_values.contains(&phi_star));

    let mut weighted = Fr::zero();
    for index in 1..=N {
        weighted += b[index] * ring_values[index - 1];
    }
    assert_eq!(weighted, target_weighted, "pair orientation missed target");
    let baseline_missing =
        delta_b * e_b + delta_o * e_o + delta_phi * (baseline_weighted - phi_star);
    let accepted_missing = delta_b * e_b + delta_o * e_o + delta_phi * (weighted - phi_star);
    assert!(
        !baseline_missing.is_zero(),
        "unoriented baseline happened to cancel"
    );
    assert!(
        accepted_missing.is_zero(),
        "degree-(n+1) coefficient did not cancel"
    );

    let mut ring = Vec::with_capacity(N + 1);
    ring.push(Fr::zero());
    ring.extend_from_slice(&ring_values);

    let mut poly_h = vec![Fr::zero(); N + 1];
    for index in 1..=N {
        poly_h[N + 1 - index] += (delta_eq * t_powers[index] - delta_b) * s_powers[index];
        poly_h[N + 1 - index] += delta_o + delta_phi * ring[index];
    }
    let mut poly_u_core = vec![Fr::zero(); N + 1];
    for index in 2..=N {
        poly_u_core[N + 1 - index] = -delta_d1 * u_powers[index];
    }
    let mut poly_u_full = poly_u_core.clone();
    poly_u_full[N] += delta_phi;
    poly_u_full[N - 1] -= delta_d2;
    let mut poly_t = vec![Fr::zero(); N + 1];
    for index in 1..=N {
        poly_t[index] = delta_eq * t_powers[index];
    }

    let c_h_g1 = msm_g1(&crs.crs_g1s, &poly_h);
    let c_u_g2 = msm_g2(&crs.crs_g2s, &poly_u_core);
    let c_t_g2 = msm_g2(&crs.crs_g2s, &poly_t);

    let a_poly = vec![r, phi_star];
    let mut inner = poly_scale(&s_poly, delta_b);
    poly_add_scaled(&mut inner, &poly_h, Fr::one());
    let mut equation = poly_mul(&b_poly, &inner);
    let a_times_u = poly_mul(&a_poly, &poly_u_full);
    poly_add_scaled(&mut equation, &a_times_u, -Fr::one());
    let s_times_t = poly_mul(&s_poly, &poly_t);
    poly_add_scaled(&mut equation, &s_times_t, -Fr::one());
    equation.resize(2 * N + 1, Fr::zero());
    equation[N + 1] -= delta_o;
    assert!(
        equation[N + 1].is_zero(),
        "unavailable degree-(n+1) coefficient is nonzero"
    );
    let pi = msm_g1(&crs.crs_g1s, &equation);

    let z = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        pi.serialize_compressed(&mut bytes).unwrap();
        bytes
    });
    let delta_h = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        c_h_g1.serialize_compressed(&mut bytes).unwrap();
        bytes
    });
    let delta_u = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        c_u_g2.serialize_compressed(&mut bytes).unwrap();
        bytes
    });
    let delta_t = hash_to_field::<Bn254>({
        let mut bytes = common_bytes.clone();
        c_t_g2.serialize_compressed(&mut bytes).unwrap();
        bytes
    });

    let (quotient_h, _) = quotient_at(&poly_h, z);
    let (quotient_u, _) = quotient_at(&poly_u_core, z);
    let (quotient_t, _) = quotient_at(&poly_t, z);
    let mut quotient_batch = poly_scale(&quotient_h, delta_h);
    poly_add_scaled(&mut quotient_batch, &quotient_u, delta_u);
    poly_add_scaled(&mut quotient_batch, &quotient_t, delta_t);
    let pi_kzg = msm_g1(&crs.crs_g1s, &quotient_batch);

    let sma_proof = SmaProof::<Bn254> {
        c_b_g2: sma_comm.c_b_g2.into_affine(),
        c_s_g1: c_s_g1.into_affine(),
        pi: pi.into_affine(),
        c_h_g1: c_h_g1.into_affine(),
        c_u_g2: c_u_g2.into_affine(),
        c_t_g2: c_t_g2.into_affine(),
        pi_kzg: pi_kzg.into_affine(),
    };

    committed_witness.push(r);
    committed_witness.push(cc_randomness);
    let link_proof = PESubspaceSnark::<Bn254>::prove(
        &lrs_pvkey.crs_link.pp,
        &lrs_pvkey.crs_link.ek,
        &committed_witness,
    );

    let signature = Signature::<Bn254> {
        sma_comm,
        sma_proof,
        cc_proof,
        link_proof,
        instance: circuit.instance.clone(),
    };
    let support_size = b
        .iter()
        .filter(|coefficient| !coefficient.is_zero())
        .count();
    let nonbinary_support_size = b
        .iter()
        .filter(|coefficient| !coefficient.is_zero() && **coefficient != Fr::one())
        .count();
    AttackBuild {
        ring,
        signature,
        swap_count,
        support_size,
        nonbinary_support_size,
        baseline_missing,
        accepted_missing,
        phi_star,
    }
}

fn ordinary_verify_catching(
    lrs_pvkey: &lrs_v2::lrs::LrsPVKey<Bn254>,
    ring: &Vec<Fr>,
    message: &str,
    signature: &Signature<Bn254>,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let mut verify_time = VerifyTime::new();
        verify::verify::<Bn254>(lrs_pvkey, ring, message, signature, &mut verify_time)
    }))
    .unwrap_or(false)
}

fn main() {
    let started = Instant::now();
    let input = env::args()
        .nth(1)
        .expect("usage: lrs_pair_swap_independent PUBLIC_KGO_POOL_JSON");
    let public_pool = load_kgo_pool(&input);

    let circ_desc = CircDescriptor {
        num_pub_io: NUM_PUB_IO_LRS_SE,
        num_commit_witness: NUM_COMMIT_WITNESS_LRS_SE,
        ioputs_name: IOPUTS_NAME_LRS_SE
            .iter()
            .map(|value| value.to_string())
            .collect(),
        path_prefix: PATH_PREFIX_LRS_SE.to_string(),
        circuit_name: CIRCUIT_NAME_LRS_SE.to_string(),
    };
    let (lrs_pvkey, circuit) = setup::setup::<Bn254>("128".to_string(), N, &circ_desc);

    let attack_started = Instant::now();
    let attack = build_attack(&lrs_pvkey, &circuit, &public_pool);
    let attack_build_seconds = attack_started.elapsed().as_secs_f64();
    let inventory = proof_inventory(&attack.signature);

    let positive = ordinary_verify_catching(&lrs_pvkey, &attack.ring, MESSAGE, &attack.signature);
    let changed_message =
        ordinary_verify_catching(&lrs_pvkey, &attack.ring, CHANGED_MESSAGE, &attack.signature);
    let mut changed_ring = attack.ring.clone();
    changed_ring.swap(1, 2);
    let changed_ring_accept =
        ordinary_verify_catching(&lrs_pvkey, &changed_ring, MESSAGE, &attack.signature);

    let outside_absent = !attack.ring[1..].contains(&attack.phi_star);
    let ring_is_kgo_permutation =
        multiset_fingerprint(&attack.ring[1..]) == multiset_fingerprint(&public_pool);
    let actual_objects = inventory.sma_bytes > 0
        && inventory.cc_bytes > 0
        && inventory.link_bytes > 0
        && inventory.typed_signature_bytes > 0;
    let overall = positive
        && !changed_message
        && !changed_ring_accept
        && outside_absent
        && ring_is_kgo_permutation
        && attack.accepted_missing.is_zero()
        && !attack.baseline_missing.is_zero()
        && attack.support_size == PAIR_COUNT
        && attack.nonbinary_support_size == PAIR_COUNT
        && actual_objects;

    println!("========================================");
    println!(
        "INDEPENDENT_AUTHOR_FULL_VERIFIER_ATTACK={}",
        if overall { "PASS" } else { "FAIL" }
    );
    println!("TARGET_COMMIT=b312e41b069857209eb680c156692bb5d2b456b4");
    println!("PROFILE=BN254_n1024_m1024");
    println!("SIGNING_QUERIES=0");
    println!("ATTACK_BINARY_SIGN_INVOCATIONS=0");
    println!("ATTACK_API_RECEIVED_RING_SECRETS=false");
    println!("ATTACKER_OUTSIDE_KEY_SOURCE=author_valid_circuit_fixture");
    println!("FRESH_MESSAGE=true");
    println!("FORGED_FRESH_MESSAGE_ACCEPT={positive}");
    println!("CHANGED_MESSAGE_ACCEPT={changed_message}");
    println!("POST_TRANSCRIPT_RING_MUTATION_ACCEPT={changed_ring_accept}");
    println!("OUTSIDE_PHI_ABSENT={outside_absent}");
    println!("RING_IS_KGO_PERMUTATION={ring_is_kgo_permutation}");
    println!("NONZERO_B_SUPPORT={}", attack.support_size);
    println!("NONBINARY_B_SUPPORT={}", attack.nonbinary_support_size);
    println!("PAIR_SWAP_COUNT={}", attack.swap_count);
    println!(
        "BASELINE_MISSING_COEFF_ZERO={}",
        attack.baseline_missing.is_zero()
    );
    println!(
        "ACCEPTED_MISSING_COEFF_ZERO={}",
        attack.accepted_missing.is_zero()
    );
    println!("COMPLETE_TYPED_SIGNATURE_CONSTRUCTED={actual_objects}");
    println!("ACTUAL_SMA_KZG_OBJECT_BYTES={}", inventory.sma_bytes);
    println!("ACTUAL_CCGRO16_OBJECT_BYTES={}", inventory.cc_bytes);
    println!("ACTUAL_CPLINK_OBJECT_BYTES={}", inventory.link_bytes);
    println!(
        "TYPED_SIGNATURE_COMPONENT_BYTES={}",
        inventory.typed_signature_bytes
    );
    println!(
        "TYPED_SIGNATURE_COMPONENT_SHA256={}",
        inventory.typed_signature_sha256
    );
    println!(
        "PUBLIC_POOL_PHI_SHA256={}",
        field_vector_sha256(&public_pool)
    );
    println!(
        "TERMINAL_RING_PHI_SHA256={}",
        field_vector_sha256(&attack.ring[1..])
    );
    println!("ATTACK_BUILD_SECONDS={attack_build_seconds:.6}");
    println!("TOTAL_SECONDS={:.6}", started.elapsed().as_secs_f64());
    println!("========================================");
    assert!(overall, "independent full author-verifier endpoint failed");
}
