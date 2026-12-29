//! ML-KEM-768, ML-DSA-44 and SLH-DSA-SHA2-128s against the NIST ACVP
//! vectors, plus round trips and interoperability with independent
//! implementations (RustCrypto `ml-kem` / `ml-dsa`, and aws-lc-rs, a
//! dev-dependency).

#![allow(unused_imports)]

use super::{arr, global, vectors};
use crate::pq::rng::{self, TrngStatus};
use crate::pq::*;

#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
fn good_trng(out: &mut [u8]) -> TrngStatus {
    use std::sync::atomic::{AtomicU64, Ordering};
    static X: AtomicU64 = AtomicU64::new(0x0123_4567_89ab_cdef);
    for b in out.iter_mut() {
        let mut x = X.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        x ^= x >> 29;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        *b = (x >> 56) as u8;
    }
    TrngStatus::Ok
}

/// Holds the global lock with a working TRNG registered.
#[cfg(any(feature = "pq-kem", feature = "pq-dsa"))]
fn with_trng() -> std::sync::MutexGuard<'static, ()> {
    let g = global();
    rng::register_trng(good_trng, None);
    g
}

#[cfg(feature = "pq-kem")]
mod kem {
    use super::*;

    #[test]
    fn mlkem768_keygen_matches_acvp() {
        let b = BoardBackend::new();
        for case in vectors::parse(include_str!("../vectors/mlkem768_keygen.txt")) {
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&case.bytes("d"));
            seed[32..].copy_from_slice(&case.bytes("z"));
            let mut ek = [0u8; MLKEM768_EK_BYTES];
            let mut dk = [0u8; MLKEM768_DK_BYTES];
            b.mlkem768_keypair_derand(&seed, &mut ek, &mut dk).unwrap();
            assert_eq!(ek.to_vec(), case.bytes("ek"), "tc {}", case.id());
            assert_eq!(dk.to_vec(), case.bytes("dk"), "tc {}", case.id());
        }
    }

    #[test]
    fn mlkem768_encaps_matches_acvp() {
        let b = BoardBackend::new();
        for case in vectors::parse(include_str!("../vectors/mlkem768_encap.txt")) {
            let ek = arr::<MLKEM768_EK_BYTES>(&case.bytes("ek"));
            let m = arr::<32>(&case.bytes("m"));
            let mut ct = [0u8; MLKEM768_CT_BYTES];
            let mut ss = [0u8; 32];
            b.mlkem768_encaps_derand(&ek, &m, &mut ct, &mut ss).unwrap();
            assert_eq!(ct.to_vec(), case.bytes("c"), "tc {}", case.id());
            assert_eq!(ss.to_vec(), case.bytes("k"), "tc {}", case.id());
        }
    }

    /// Valid ciphertexts give the shared key; modified ones give the
    /// implicit-rejection key ACVP lists (never an error).
    #[test]
    fn mlkem768_decaps_matches_acvp_including_implicit_rejection() {
        let b = BoardBackend::new();
        let cases = vectors::parse(include_str!("../vectors/mlkem768_decap.txt"));
        assert!(
            cases.iter().any(|c| !c.flag("passed")),
            "rejection cases present"
        );
        for case in cases {
            let dk = arr::<MLKEM768_DK_BYTES>(&case.bytes("dk"));
            let ct = arr::<MLKEM768_CT_BYTES>(&case.bytes("c"));
            let mut ss = [0u8; 32];
            b.mlkem768_decaps(&dk, &ct, &mut ss).unwrap();
            assert_eq!(ss.to_vec(), case.bytes("k"), "tc {}", case.id());
        }
    }

    #[test]
    fn mlkem768_random_round_trip_uses_the_rng() {
        let _g = with_trng();
        let b = BoardBackend::new();
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        let mut dk = [0u8; MLKEM768_DK_BYTES];
        b.mlkem768_keypair(&mut ek, &mut dk).unwrap();
        let (mut ct, mut ss1, mut ss2) = ([0u8; MLKEM768_CT_BYTES], [0u8; 32], [0u8; 32]);
        b.mlkem768_encaps(&ek, &mut ct, &mut ss1).unwrap();
        b.mlkem768_decaps(&dk, &ct, &mut ss2).unwrap();
        assert_eq!(ss1, ss2);
        ct[5] ^= 1;
        b.mlkem768_decaps(&dk, &ct, &mut ss2).unwrap();
        assert_ne!(ss1, ss2);
    }

    #[test]
    fn mlkem768_keypair_fails_closed_without_entropy() {
        let _g = global();
        fn broken(_: &mut [u8]) -> TrngStatus {
            TrngStatus::SeedError
        }
        rng::register_trng(broken, None);
        let b = BoardBackend::new();
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        let mut dk = [0u8; MLKEM768_DK_BYTES];
        assert!(matches!(
            b.mlkem768_keypair(&mut ek, &mut dk),
            Err(PqError::Rng(_))
        ));
        let mut ct = [0u8; MLKEM768_CT_BYTES];
        let mut ss = [0u8; 32];
        assert!(matches!(
            b.mlkem768_encaps(&ek, &mut ct, &mut ss),
            Err(PqError::Rng(_)) | Err(PqError::BadInput)
        ));
        rng::clear_trng();
    }

    #[test]
    fn mlkem768_rejects_a_malformed_encapsulation_key() {
        let b = BoardBackend::new();
        // Coefficients must be below q = 3329: 0xff bytes encode 4095.
        let ek = [0xffu8; MLKEM768_EK_BYTES];
        let (mut ct, mut ss) = ([0u8; MLKEM768_CT_BYTES], [0u8; 32]);
        assert_eq!(
            b.mlkem768_encaps_derand(&ek, &[7; 32], &mut ct, &mut ss),
            Err(PqError::BadInput)
        );
    }

    /// Independent implementation: RustCrypto `ml-kem`.
    #[test]
    fn mlkem768_interoperates_with_rustcrypto() {
        use ml_kem::{Decapsulate, KeyExport, MlKem768};
        let b = BoardBackend::new();
        let seed = [0x42u8; 64];
        let theirs = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let mut ek = [0u8; MLKEM768_EK_BYTES];
        let mut dk = [0u8; MLKEM768_DK_BYTES];
        b.mlkem768_keypair_derand(&seed, &mut ek, &mut dk).unwrap();
        assert_eq!(theirs.encapsulation_key().to_bytes().as_slice(), &ek[..]);

        let m = [0x17u8; 32];
        let (their_ct, their_ss) = theirs
            .encapsulation_key()
            .encapsulate_deterministic(&m.into());
        let (mut ct, mut ss) = ([0u8; MLKEM768_CT_BYTES], [0u8; 32]);
        b.mlkem768_encaps_derand(&ek, &m, &mut ct, &mut ss).unwrap();
        assert_eq!(their_ct.as_slice(), &ct[..]);
        assert_eq!(their_ss.as_slice(), &ss[..]);

        // Their decapsulation of a tampered ciphertext matches ours.
        ct[100] ^= 0x40;
        b.mlkem768_decaps(&dk, &ct, &mut ss).unwrap();
        let tampered = ml_kem::Ciphertext::<MlKem768>::try_from(&ct[..]).unwrap();
        assert_eq!(theirs.decapsulate(&tampered).as_slice(), &ss[..]);
    }
}

#[cfg(any(feature = "pq-dsa", feature = "pq-dsa-verify"))]
mod dsa {
    use super::*;

    #[test]
    fn mldsa44_verify_matches_acvp() {
        let b = BoardBackend::new();
        let cases = vectors::parse(include_str!("../vectors/mldsa44_sigver.txt"));
        assert!(cases.iter().any(|c| !c.flag("passed")));
        for case in cases {
            let pk = arr::<MLDSA44_PK_BYTES>(&case.bytes("pk"));
            let sig = case.bytes("signature");
            let result = match <[u8; MLDSA44_SIG_BYTES]>::try_from(&sig[..]) {
                Ok(sig) => {
                    b.mldsa44_verify(&pk, &case.bytes("message"), &case.bytes("context"), &sig)
                }
                Err(_) => Err(PqError::BadInput),
            };
            assert_eq!(result.is_ok(), case.flag("passed"), "tc {}", case.id());
        }
    }

    #[test]
    fn mldsa44_verify_rejects_long_context() {
        let b = BoardBackend::new();
        let r = b.mldsa44_verify(
            &[0; MLDSA44_PK_BYTES],
            b"m",
            &[0; 256],
            &[0; MLDSA44_SIG_BYTES],
        );
        assert_eq!(r, Err(PqError::BadInput));
    }
}

#[cfg(feature = "pq-dsa")]
mod dsa_sign {
    use super::*;

    #[test]
    fn mldsa44_keygen_matches_acvp() {
        let b = BoardBackend::new();
        for case in vectors::parse(include_str!("../vectors/mldsa44_keygen.txt")) {
            let mut pk = [0u8; MLDSA44_PK_BYTES];
            let mut sk = [0u8; MLDSA44_SK_BYTES];
            b.mldsa44_keypair_derand(&arr(&case.bytes("seed")), &mut pk, &mut sk)
                .unwrap();
            assert_eq!(pk.to_vec(), case.bytes("pk"), "tc {}", case.id());
            assert_eq!(sk.to_vec(), case.bytes("sk"), "tc {}", case.id());
        }
    }

    #[test]
    fn exhausted_signing_attempts_are_their_own_error() {
        assert_eq!(
            crate::pq::native::rc_dsa(-4),
            Err(PqError::SignAttemptsExhausted)
        );
        assert_eq!(crate::pq::native::rc_dsa(-7), Err(PqError::BadInput));
        assert_eq!(crate::pq::native::rc_dsa(0), Ok(()));
    }

    #[test]
    fn mldsa44_sign_matches_acvp() {
        let b = BoardBackend::new();
        for case in vectors::parse(include_str!("../vectors/mldsa44_siggen.txt")) {
            let sk = arr::<MLDSA44_SK_BYTES>(&case.bytes("sk"));
            let mut sig = [0u8; MLDSA44_SIG_BYTES];
            b.mldsa44_sign_derand(
                &sk,
                &case.bytes("message"),
                &case.bytes("context"),
                &arr(&case.bytes("rnd")),
                &mut sig,
            )
            .unwrap();
            assert_eq!(sig.to_vec(), case.bytes("signature"), "tc {}", case.id());
        }
    }

    #[test]
    fn mldsa44_hedged_sign_verifies_and_binds_message_and_context() {
        let _g = with_trng();
        let b = BoardBackend::new();
        let mut pk = [0u8; MLDSA44_PK_BYTES];
        let mut sk = [0u8; MLDSA44_SK_BYTES];
        b.mldsa44_keypair_derand(&[9; 32], &mut pk, &mut sk)
            .unwrap();
        let mut sig = [0u8; MLDSA44_SIG_BYTES];
        b.mldsa44_sign(&sk, b"roster v1", b"ctx", &mut sig).unwrap();
        b.mldsa44_verify(&pk, b"roster v1", b"ctx", &sig).unwrap();
        assert_eq!(
            b.mldsa44_verify(&pk, b"roster v2", b"ctx", &sig),
            Err(PqError::AuthFailed)
        );
        assert_eq!(
            b.mldsa44_verify(&pk, b"roster v1", b"ctY", &sig),
            Err(PqError::AuthFailed)
        );
        let mut bad = sig;
        bad[40] ^= 1;
        assert_eq!(
            b.mldsa44_verify(&pk, b"roster v1", b"ctx", &bad),
            Err(PqError::AuthFailed)
        );
        // Hedged signing: two signatures of the same message differ.
        let mut sig2 = [0u8; MLDSA44_SIG_BYTES];
        b.mldsa44_sign(&sk, b"roster v1", b"ctx", &mut sig2)
            .unwrap();
        assert_ne!(sig, sig2);
        assert_eq!(
            b.mldsa44_sign(&sk, b"m", &[0; 256], &mut sig2),
            Err(PqError::BadInput)
        );
    }

    #[test]
    fn mldsa44_sign_fails_closed_without_entropy() {
        let _g = global();
        fn broken(_: &mut [u8]) -> TrngStatus {
            TrngStatus::ClockError
        }
        rng::register_trng(broken, None);
        let b = BoardBackend::new();
        let mut pk = [0u8; MLDSA44_PK_BYTES];
        let mut sk = [0u8; MLDSA44_SK_BYTES];
        b.mldsa44_keypair_derand(&[9; 32], &mut pk, &mut sk)
            .unwrap();
        let mut sig = [0u8; MLDSA44_SIG_BYTES];
        assert!(matches!(
            b.mldsa44_sign(&sk, b"m", b"", &mut sig),
            Err(PqError::Rng(_))
        ));
        rng::clear_trng();
    }

    /// Independent implementation: RustCrypto `ml-dsa`.
    #[test]
    fn mldsa44_interoperates_with_rustcrypto() {
        use ml_dsa::{Keypair, MlDsa44, Signature, SigningKey};
        let b = BoardBackend::new();
        let seed = [0x5eu8; 32];
        let theirs = SigningKey::<MlDsa44>::from_seed(&seed.into());
        let vk = theirs.verifying_key();
        let mut pk = [0u8; MLDSA44_PK_BYTES];
        let mut sk = [0u8; MLDSA44_SK_BYTES];
        b.mldsa44_keypair_derand(&seed, &mut pk, &mut sk).unwrap();
        assert_eq!(vk.encode().as_slice(), &pk[..]);

        // Deterministic signing (rnd = 0) gives the same bytes.
        let their_sig = theirs
            .expanded_key()
            .sign_deterministic(b"msg", b"ctx")
            .unwrap();
        let mut sig = [0u8; MLDSA44_SIG_BYTES];
        b.mldsa44_sign_derand(&sk, b"msg", b"ctx", &[0; 32], &mut sig)
            .unwrap();
        assert_eq!(their_sig.encode().as_slice(), &sig[..]);

        // Each verifies the other's hedged signature.
        let _g = with_trng();
        b.mldsa44_sign(&sk, b"other", b"", &mut sig).unwrap();
        let parsed = Signature::<MlDsa44>::try_from(&sig[..]).unwrap();
        assert!(vk.verify_with_context(b"other", b"", &parsed));
    }
}

#[cfg(feature = "pq-slh-verify")]
mod slh {
    use super::*;

    #[test]
    fn slhdsa128s_verify_matches_acvp() {
        let b = BoardBackend::new();
        let cases = vectors::parse(include_str!("../vectors/slhdsa128s_sigver.txt"));
        assert!(cases.iter().any(|c| c.flag("passed")));
        assert!(cases.iter().any(|c| !c.flag("passed")));
        for case in cases {
            let pk = arr::<SLHDSA128S_PK_BYTES>(&case.bytes("pk"));
            let sig = case.bytes("signature");
            let result = match <[u8; SLHDSA128S_SIG_BYTES]>::try_from(&sig[..]) {
                Ok(sig) => {
                    b.slhdsa128s_verify(&pk, &case.bytes("message"), &case.bytes("context"), &sig)
                }
                Err(_) => Err(PqError::BadInput),
            };
            assert_eq!(result.is_ok(), case.flag("passed"), "tc {}", case.id());
        }
    }
}

mod aws_lc_interop {
    use super::super::AwsLcBackend;
    use super::*;

    #[cfg(feature = "pq-kem")]
    #[test]
    fn mlkem768_board_and_aws_lc_interoperate() {
        let _g = with_trng();
        let (board, aws) = (BoardBackend::new(), AwsLcBackend::new());
        for (keygen, enc) in [
            (&board as &dyn KemBackend, &aws as &dyn KemBackend),
            (&aws, &board),
        ] {
            let mut ek = [0u8; MLKEM768_EK_BYTES];
            let mut dk = [0u8; MLKEM768_DK_BYTES];
            keygen.mlkem768_keypair(&mut ek, &mut dk).unwrap();
            let (mut ct, mut ss1, mut ss2) = ([0u8; MLKEM768_CT_BYTES], [0u8; 32], [0u8; 32]);
            enc.mlkem768_encaps(&ek, &mut ct, &mut ss1).unwrap();
            keygen.mlkem768_decaps(&dk, &ct, &mut ss2).unwrap();
            assert_eq!(ss1, ss2);
        }
    }

    #[test]
    fn aws_lc_mldsa44_keygen_matches_acvp() {
        let aws = AwsLcBackend::new();
        for case in vectors::parse(include_str!("../vectors/mldsa44_keygen.txt")) {
            let mut pk = [0u8; MLDSA44_PK_BYTES];
            let mut sk = [0u8; MLDSA44_SK_BYTES];
            aws.mldsa44_keypair_derand(&arr(&case.bytes("seed")), &mut pk, &mut sk)
                .unwrap();
            assert_eq!(pk.to_vec(), case.bytes("pk"), "tc {}", case.id());
            assert_eq!(sk.to_vec(), case.bytes("sk"), "tc {}", case.id());
        }
    }

    #[cfg(feature = "pq-dsa")]
    #[test]
    fn mldsa44_board_and_aws_lc_interoperate() {
        let _g = with_trng();
        let (board, aws) = (BoardBackend::new(), AwsLcBackend::new());
        let seed = [0x33u8; 32];
        let (mut pk_b, mut sk_b) = ([0u8; MLDSA44_PK_BYTES], [0u8; MLDSA44_SK_BYTES]);
        let (mut pk_a, mut sk_a) = ([0u8; MLDSA44_PK_BYTES], [0u8; MLDSA44_SK_BYTES]);
        board
            .mldsa44_keypair_derand(&seed, &mut pk_b, &mut sk_b)
            .unwrap();
        aws.mldsa44_keypair_derand(&seed, &mut pk_a, &mut sk_a)
            .unwrap();
        assert_eq!(pk_a, pk_b);
        assert_eq!(sk_a, sk_b);
        let mut sig = [0u8; MLDSA44_SIG_BYTES];
        aws.mldsa44_sign(&sk_a, b"m", b"c", &mut sig).unwrap();
        board.mldsa44_verify(&pk_b, b"m", b"c", &sig).unwrap();
        board.mldsa44_sign(&sk_b, b"m", b"c", &mut sig).unwrap();
        aws.mldsa44_verify(&pk_a, b"m", b"c", &sig).unwrap();
        assert_eq!(
            aws.mldsa44_verify(&pk_a, b"m", b"d", &sig),
            Err(PqError::AuthFailed)
        );
    }
}
