use composite_mldsa_p384::{
    composite_pk_sha256, composite_sign_m_prime_with_p384, composite_verify_raw,
    der::{decode_rfc10073_signature, encode_rfc10073_signature, MAX_RFC10073_SIG_LEN},
    mldsa87_derive_pk, mldsa87_sign_m_prime, mldsa87_verify_m_prime, p384_public_key_sec1,
    p384_sign_prehash_deterministic,
    ssh::{
        decode_ssh_pubkey, decode_ssh_signature, encode_ssh_pubkey, encode_ssh_signature,
        format_authorized_key, parse_authorized_key, ssh_fingerprint_sha256, sshfp_sha256_hex,
        verify_ssh_signature, SSH_KEY_TYPE, SSH_PUBLIC_KEY_BLOB_LEN,
    },
    MPrime, StreamingSha512, COMPOSITE_LABEL, COMPOSITE_PREFIX, MLDSA87_PK_LEN, MLDSA87_SIG_LEN,
    P384_PK_SEC1_LEN, P384_SIG_RAW_LEN, RAW_COMPOSITE_SIG_LEN,
};
use fips204::ml_dsa_87::KG as Fips204Kg;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use rand_chacha::ChaCha8Rng;
use rand_core::SeedableRng;

#[test]
fn draft_sshm_composite_sigs_01_appendix_example_key() {
    let mldsa_seed: [u8; 32] =
        hex::decode("6892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54")
            .unwrap()
            .try_into()
            .unwrap();
    let p384_d: [u8; 48] = hex::decode(
        "95374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2",
    )
    .unwrap()
    .try_into()
    .unwrap();
    let expected_q: [u8; 97] = hex::decode(
        "04140e8b240a044886ae4e9704dac6be8c8da605ce96263918668e5a63a112e09b1286f82e2679018996c6a7bbcf4e31b86b4808e8a7e95a794ac62d758e3f2bef36d576dea502968cd5276aa48e4a44e90fef7b3f172af030b8f399a045b22d69",
    )
    .unwrap()
    .try_into()
    .unwrap();

    let mut mldsa_pk = [0u8; MLDSA87_PK_LEN];
    mldsa87_derive_pk(&mldsa_seed, &mut mldsa_pk).unwrap();
    let q_sec1 = p384_public_key_sec1(&p384_d).unwrap();
    assert_eq!(q_sec1, expected_q);

    // Cross-check ML-DSA-87 public key against independent pure-Rust fips204 crate.
    let (fips_pk, _) = Fips204Kg::keygen_from_seed(&mldsa_seed);
    assert_eq!(mldsa_pk, fips_pk.into_bytes());

    let ssh_blob = encode_ssh_pubkey(&mldsa_pk, &q_sec1).unwrap();
    assert_eq!(ssh_blob.len(), SSH_PUBLIC_KEY_BLOB_LEN);
    assert_eq!(
        sshfp_sha256_hex(&ssh_blob),
        "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd"
    );

    let (dec_mldsa, dec_q) = decode_ssh_pubkey(&ssh_blob).unwrap();
    assert_eq!(dec_mldsa, mldsa_pk);
    assert_eq!(dec_q, q_sec1);

    let auth_line = format_authorized_key(&ssh_blob, Some("test@nitrokey"));
    assert!(auth_line.starts_with("ssh-mldsa87-p384 "));
    let parsed_blob = parse_authorized_key(&auth_line).unwrap();
    assert_eq!(parsed_blob, ssh_blob);
    assert!(ssh_fingerprint_sha256(&ssh_blob).starts_with("SHA256:"));
}

#[test]
fn fips204_bidirectional_cross_implementation() {
    // 1. Fixed NIST-style seed -> mldsa-native sign, fips204 verify; and fips204 sign, mldsa-native verify.
    let seed = [0x42u8; 32];
    let rnd = [0x11u8; 32];
    let msg = b"FIPS 204 ML-DSA-87 cross-implementation test";
    let ctx = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

    let mut native_pk = [0u8; MLDSA87_PK_LEN];
    mldsa87_derive_pk(&seed, &mut native_pk).unwrap();
    let (fips_pk, fips_sk) = Fips204Kg::keygen_from_seed(&seed);
    assert_eq!(native_pk, fips_pk.clone().into_bytes());

    // Direction A: mldsa87-native-sys signs -> fips204 verifies
    let m_prime = MPrime::from_message(msg, b"").unwrap();
    let mut native_sig = [0u8; MLDSA87_SIG_LEN];
    mldsa87_sign_m_prime(&seed, &m_prime, &rnd, &mut native_sig).unwrap();
    assert!(fips_pk.verify(m_prime.as_bytes(), &native_sig, ctx));

    // Direction B: fips204 signs -> mldsa87-native-sys verifies
    let mut rng = ChaCha8Rng::from_seed([0x77u8; 32]);
    let fips_sig = fips_sk.try_sign_with_rng(&mut rng, m_prime.as_bytes(), ctx).unwrap();
    assert!(mldsa87_verify_m_prime(&native_pk, &m_prime, &fips_sig));
}

#[test]
fn m_prime_layout_and_streaming_match() {
    let msg = b"hello composite world - streaming check";
    let mut acc = StreamingSha512::new();
    acc.update(&msg[..7]);
    acc.update(&msg[7..]);
    assert_eq!(acc.total_len(), msg.len());

    let m_prime_stream = acc.finalize_m_prime(b"app-ctx").unwrap();
    let m_prime_one = MPrime::from_message(msg, b"app-ctx").unwrap();
    assert_eq!(m_prime_stream.as_bytes(), m_prime_one.as_bytes());

    let bytes = m_prime_one.as_bytes();
    assert_eq!(&bytes[..32], COMPOSITE_PREFIX);
    assert_eq!(&bytes[32..65], COMPOSITE_LABEL);
    assert_eq!(bytes[65], 7u8);
    assert_eq!(&bytes[66..73], b"app-ctx");
    assert_eq!(bytes.len(), 32 + 33 + 1 + 7 + 64);

    // Context > 255 must be rejected
    assert!(MPrime::from_message(msg, &[0u8; 256]).is_err());
}

#[test]
fn composite_sign_verify_ssh_and_mandatory_dual_verification() {
    let mldsa_seed = [0xA5u8; 32];
    let p384_d = [0x3Bu8; 48];
    let rnd = [0x5Cu8; 32];
    let msg = b"SSH_USERAUTH_REQUEST payload for ssh-mldsa87-p384";

    let mut mldsa_pk = [0u8; MLDSA87_PK_LEN];
    mldsa87_derive_pk(&mldsa_seed, &mut mldsa_pk).unwrap();
    let q_sec1 = p384_public_key_sec1(&p384_d).unwrap();
    let pubkey_blob = encode_ssh_pubkey(&mldsa_pk, &q_sec1).unwrap();

    let m_prime = MPrime::from_message(msg, b"").unwrap();
    let mut raw_sig = [0u8; RAW_COMPOSITE_SIG_LEN];
    composite_sign_m_prime_with_p384(&mldsa_seed, &m_prime, &rnd, &mut raw_sig, |digest| {
        p384_sign_prehash_deterministic(&p384_d, digest)
    })
    .unwrap();

    // Raw verify succeeds
    assert!(composite_verify_raw(&mldsa_pk, &q_sec1, msg, b"", &raw_sig));
    // Context separation: verifying with non-empty ctx MUST fail
    assert!(!composite_verify_raw(&mldsa_pk, &q_sec1, msg, b"ctx", &raw_sig));

    // SSH wire signature round-trip & verify
    let mldsa_sig: &[u8; MLDSA87_SIG_LEN] = &raw_sig[..MLDSA87_SIG_LEN].try_into().unwrap();
    let p384_rs: &[u8; P384_SIG_RAW_LEN] = &raw_sig[MLDSA87_SIG_LEN..].try_into().unwrap();
    let ssh_sig = encode_ssh_signature(mldsa_sig, p384_rs).unwrap();
    assert!(verify_ssh_signature(&pubkey_blob, msg, &ssh_sig));

    // Tamper tests: EVERY single bit flip must fail (no downgrade to single algorithm!)
    // 1. Tamper message
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 1;
    assert!(!verify_ssh_signature(&pubkey_blob, &bad_msg, &ssh_sig));

    // 2. Tamper ML-DSA signature byte only (P-384 remains valid!)
    let mut bad_mldsa_raw = raw_sig;
    bad_mldsa_raw[100] ^= 0x01;
    let bad_mldsa_ssh = encode_ssh_signature(
        &bad_mldsa_raw[..MLDSA87_SIG_LEN].try_into().unwrap(),
        p384_rs,
    )
    .unwrap();
    assert!(!verify_ssh_signature(&pubkey_blob, msg, &bad_mldsa_ssh));

    // 3. Tamper ECDSA P-384 `r` byte only (ML-DSA-87 remains valid!)
    let mut bad_r = *p384_rs;
    bad_r[10] ^= 0x01;
    let bad_r_ssh = encode_ssh_signature(mldsa_sig, &bad_r).unwrap();
    assert!(!verify_ssh_signature(&pubkey_blob, msg, &bad_r_ssh));

    // 4. Tamper ECDSA P-384 `s` byte only (ML-DSA-87 remains valid!)
    let mut bad_s = *p384_rs;
    bad_s[48 + 10] ^= 0x01;
    let bad_s_ssh = encode_ssh_signature(mldsa_sig, &bad_s).unwrap();
    assert!(!verify_ssh_signature(&pubkey_blob, msg, &bad_s_ssh));

    // 5. Wrong P-384 public key with valid ML-DSA key
    let other_q = p384_public_key_sec1(&[0x77u8; 48]).unwrap();
    let wrong_p384_pk = encode_ssh_pubkey(&mldsa_pk, &other_q).unwrap();
    assert!(!verify_ssh_signature(&wrong_p384_pk, msg, &ssh_sig));

    // 6. Wrong ML-DSA public key with valid P-384 key
    let mut other_mldsa_pk = [0u8; MLDSA87_PK_LEN];
    mldsa87_derive_pk(&[0x99u8; 32], &mut other_mldsa_pk).unwrap();
    let wrong_mldsa_pk = encode_ssh_pubkey(&other_mldsa_pk, &q_sec1).unwrap();
    assert!(!verify_ssh_signature(&wrong_mldsa_pk, msg, &ssh_sig));

    // 7. RFC 10073 DER signature round-trip
    let mut der_buf = [0u8; MAX_RFC10073_SIG_LEN];
    let der_len = encode_rfc10073_signature(mldsa_sig, p384_rs, &mut der_buf).unwrap();
    let (dec_mldsa_sig, dec_rs) = decode_rfc10073_signature(&der_buf[..der_len]).unwrap();
    assert_eq!(dec_mldsa_sig, mldsa_sig);
    assert_eq!(&dec_rs, p384_rs);

    // pk_sha256 deterministic sanity
    assert_eq!(
        composite_pk_sha256(&mldsa_pk, &q_sec1),
        composite_pk_sha256(&mldsa_pk, &q_sec1)
    );
}

#[test]
fn strict_ssh_parser_rejects_malformed_inputs() {
    let mldsa_seed = [0x12u8; 32];
    let p384_d = [0x34u8; 48];
    let mut mldsa_pk = [0u8; MLDSA87_PK_LEN];
    mldsa87_derive_pk(&mldsa_seed, &mut mldsa_pk).unwrap();
    let q_sec1 = p384_public_key_sec1(&p384_d).unwrap();
    let pubkey_blob = encode_ssh_pubkey(&mldsa_pk, &q_sec1).unwrap();

    // Truncated pubkey
    assert!(decode_ssh_pubkey(&pubkey_blob[..pubkey_blob.len() - 1]).is_err());

    // Trailing byte on pubkey
    let mut trailing = pubkey_blob.clone();
    trailing.push(0x00);
    assert!(decode_ssh_pubkey(&trailing).is_err());

    // Wrong algorithm name
    let mut wrong_alg = Vec::new();
    wrong_alg.extend_from_slice(&(19u32).to_be_bytes());
    wrong_alg.extend_from_slice(b"ssh-mldsa44-ed25519");
    wrong_alg.extend_from_slice(&pubkey_blob[4 + SSH_KEY_TYPE.len()..]);
    assert!(decode_ssh_pubkey(&wrong_alg).is_err());

    // Off-curve EC point (Q[1] ^= 1)
    let mut bad_q = q_sec1;
    bad_q[1] ^= 1;
    let bad_q_blob = encode_ssh_pubkey(&mldsa_pk, &bad_q).unwrap();
    assert!(decode_ssh_pubkey(&bad_q_blob).is_err());

    // Compressed point prefix (0x02 instead of 0x04)
    let mut compressed_q = [0u8; P384_PK_SEC1_LEN];
    compressed_q.copy_from_slice(&q_sec1);
    compressed_q[0] = 0x02;
    assert!(encode_ssh_pubkey(&mldsa_pk, &compressed_q).is_err());

    // Malformed mpint (zero r)
    let mut zero_rs = [1u8; P384_SIG_RAW_LEN];
    zero_rs[..48].fill(0);
    let mldsa_sig = [0u8; MLDSA87_SIG_LEN];
    assert!(encode_ssh_signature(&mldsa_sig, &zero_rs).is_err());

    // Manually craft signature with non-minimal mpint (leading 0x00 before 0x01)
    let mut csig = Vec::new();
    csig.extend_from_slice(&mldsa_sig);
    csig.extend_from_slice(&2u32.to_be_bytes());
    csig.extend_from_slice(&[0x00, 0x01]); // non-minimal
    csig.extend_from_slice(&1u32.to_be_bytes());
    csig.extend_from_slice(&[0x01]);
    let mut bad_sig = Vec::new();
    bad_sig.extend_from_slice(&(SSH_KEY_TYPE.len() as u32).to_be_bytes());
    bad_sig.extend_from_slice(SSH_KEY_TYPE.as_bytes());
    bad_sig.extend_from_slice(&(csig.len() as u32).to_be_bytes());
    bad_sig.extend_from_slice(&csig);
    assert!(decode_ssh_signature(&bad_sig).is_err());
}

#[test]
fn p384_failure_leaves_zeroized_sig_buffer() {
    let mldsa_seed = [0x55u8; 32];
    let rnd = [0x66u8; 32];
    let m_prime = MPrime::from_message(b"fail test", b"").unwrap();
    let mut out = [0xAAu8; RAW_COMPOSITE_SIG_LEN];
    let res = composite_sign_m_prime_with_p384(&mldsa_seed, &m_prime, &rnd, &mut out, |_| {
        Err::<[u8; P384_SIG_RAW_LEN], _>("p384 hw error")
    });
    assert!(res.is_err());
    assert!(out.iter().all(|&b| b == 0));
}
