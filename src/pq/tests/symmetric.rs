//! SHA-256, HMAC, HKDF, the AEADs and the HMAC-DRBG construction against
//! published vectors.

use super::{arr, global, hex, vectors};
use crate::pq::{AeadAlg, BoardBackend, PqError, SymmetricBackend, kdf};

fn sha256_kats<B: SymmetricBackend>(b: &B) {
    // FIPS 180-4 examples (NIST CSRC "SHA_All" example values).
    let cases: [(&[u8], &str); 3] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (msg, want) in cases {
        assert_eq!(b.sha256(&[msg]).unwrap().to_vec(), hex(want));
        // Any split into chunks hashes the concatenation.
        if msg.len() > 2 {
            let (x, y) = msg.split_at(msg.len() / 3);
            let (y, z) = y.split_at(1);
            assert_eq!(b.sha256(&[x, b"", y, z]).unwrap().to_vec(), hex(want));
        }
    }
}

fn hmac_kats<B: SymmetricBackend>(b: &B) {
    // RFC 4231 test cases 1, 2, 6 and 7 (6 and 7: key longer than a block).
    let long_key = [0xaa; 131];
    let cases: [(&[u8], &[u8], &str); 4] = [
        (&[0x0b; 20], b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            &long_key,
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ];
    for (key, msg, want) in cases {
        assert_eq!(b.hmac_sha256(key, &[msg]).unwrap().to_vec(), hex(want));
        let (x, y) = msg.split_at(3);
        assert_eq!(b.hmac_sha256(key, &[x, y]).unwrap().to_vec(), hex(want));
    }
}

fn hkdf_kats<B: SymmetricBackend>(b: &B) {
    // RFC 5869 A.1 and A.3.
    let ikm = [0x0b; 22];
    let prk = kdf::hkdf_extract(b, &hex("000102030405060708090a0b0c"), &ikm).unwrap();
    assert_eq!(
        prk.to_vec(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    kdf::hkdf_expand(b, &prk, &hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    let prk = kdf::hkdf_extract(b, b"", &ikm).unwrap();
    assert_eq!(
        prk.to_vec(),
        hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    );
    kdf::hkdf(b, b"", &ikm, b"", &mut okm).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
    );
    // Length limits: 255 blocks at most, and a PRK of at least one hash.
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert_eq!(
        kdf::hkdf_expand(b, &prk, b"", &mut too_long),
        Err(PqError::BadInput)
    );
    assert_eq!(
        kdf::hkdf_expand(b, &prk[..31], b"", &mut okm),
        Err(PqError::BadInput)
    );
}

#[allow(clippy::too_many_arguments)]
fn aead_kat<B: SymmetricBackend>(
    b: &B,
    alg: AeadAlg,
    key: &str,
    nonce: &str,
    aad: &str,
    pt: &[u8],
    ct: &str,
    tag: &str,
) {
    let key = arr::<32>(&hex(key));
    let nonce = arr::<12>(&hex(nonce));
    let aad = hex(aad);
    let mut buf = pt.to_vec();
    let got = b.aead_seal(alg, &key, &nonce, &aad, &mut buf).unwrap();
    assert_eq!(buf, hex(ct), "{alg:?} ciphertext");
    assert_eq!(got.to_vec(), hex(tag), "{alg:?} tag");
    b.aead_open(alg, &key, &nonce, &aad, &mut buf, &got)
        .unwrap();
    assert_eq!(buf, pt);

    // A flipped tag, ciphertext or AAD bit fails and leaves no plaintext.
    let mut sealed = pt.to_vec();
    let tag = b.aead_seal(alg, &key, &nonce, &aad, &mut sealed).unwrap();
    let mut bad_tag = tag;
    bad_tag[0] ^= 1;
    let mut work = sealed.clone();
    assert_eq!(
        b.aead_open(alg, &key, &nonce, &aad, &mut work, &bad_tag),
        Err(PqError::AuthFailed)
    );
    assert!(
        work.iter().all(|&x| x == 0),
        "{alg:?}: failed open must wipe"
    );
    if !sealed.is_empty() {
        let mut work = sealed.clone();
        work[0] ^= 0x80;
        assert_eq!(
            b.aead_open(alg, &key, &nonce, &aad, &mut work, &tag),
            Err(PqError::AuthFailed)
        );
        assert!(work.iter().all(|&x| x == 0));
    }
    let mut work = sealed.clone();
    let mut other_aad = aad.clone();
    other_aad.push(0);
    assert_eq!(
        b.aead_open(alg, &key, &nonce, &other_aad, &mut work, &tag),
        Err(PqError::AuthFailed)
    );
}

const RFC8439_PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

fn chacha_kats<B: SymmetricBackend>(b: &B) {
    // RFC 8439 section 2.8.2.
    aead_kat(
        b,
        AeadAlg::ChaCha20Poly1305,
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        "070000004041424344454647",
        "50515253c0c1c2c3c4c5c6c7",
        RFC8439_PT,
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
        "1ae10b594f09e26a7e902ecbd0600691",
    );
}

#[cfg(any(feature = "pq-aes-gcm-soft", feature = "crypto-aws-lc"))]
fn gcm_kats<B: SymmetricBackend>(b: &B) {
    // McGrew and Viega, "The Galois/Counter Mode of Operation", test cases
    // 13, 14 and 16 (AES-256).
    let zero_key = "0000000000000000000000000000000000000000000000000000000000000000";
    let zero_iv = "000000000000000000000000";
    aead_kat(
        b,
        AeadAlg::Aes256Gcm,
        zero_key,
        zero_iv,
        "",
        b"",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    );
    aead_kat(
        b,
        AeadAlg::Aes256Gcm,
        zero_key,
        zero_iv,
        "",
        &[0u8; 16],
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    );
    aead_kat(
        b,
        AeadAlg::Aes256Gcm,
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        &hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        ),
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    );
}

#[test]
fn board_sha256_hmac_hkdf_match_published_vectors() {
    let _g = global();
    let b = BoardBackend::new();
    sha256_kats(&b);
    hmac_kats(&b);
    hkdf_kats(&b);
}

#[test]
fn board_chacha20_poly1305_matches_rfc8439() {
    let _g = global();
    chacha_kats(&BoardBackend::new());
}

#[cfg(feature = "pq-aes-gcm-soft")]
#[test]
fn board_aes256_gcm_matches_gcm_spec() {
    let _g = global();
    gcm_kats(&BoardBackend::new());
}

#[cfg(not(any(feature = "pq-aes-gcm-soft", feature = "crypto-hw-aes")))]
#[test]
fn board_without_aes_reports_unsupported() {
    let b = BoardBackend::new();
    let mut buf = [0u8; 4];
    assert_eq!(
        b.aead_seal(AeadAlg::Aes256Gcm, &[0; 32], &[0; 12], b"", &mut buf),
        Err(PqError::Unsupported)
    );
}

#[cfg(feature = "crypto-aws-lc")]
#[test]
fn aws_lc_symmetric_matches_published_vectors() {
    let b = crate::pq::AwsLcBackend::new();
    sha256_kats(&b);
    hmac_kats(&b);
    hkdf_kats(&b);
    chacha_kats(&b);
    gcm_kats(&b);
}

#[test]
fn hmac_drbg_matches_cavp() {
    let cases = vectors::parse(include_str!("../vectors/hmac_drbg_sha256.txt"));
    assert_eq!(cases.len(), 32);
    for case in &cases {
        let want = case.bytes("out");
        let mut got = vec![0u8; want.len()];
        let reseed = (case.get("kind") == "pr_false").then(|| case.bytes("reseed"));
        crate::pq::rng::testing::drbg_kat(
            &case.bytes("entropy"),
            &case.bytes("nonce"),
            &case.bytes("pers"),
            reseed.as_deref(),
            &mut got,
        );
        assert_eq!(got, want, "entropy {}", case.get("entropy"));
    }
}

/// HMAC that works for the first `ok` calls and then reports a hardware
/// error (a HASH peripheral failing mid-derivation).
struct FailAfter {
    ok: core::cell::Cell<u32>,
}

impl SymmetricBackend for FailAfter {
    fn sha256(&self, chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        BoardBackend::new().sha256(chunks)
    }
    fn hmac_sha256(&self, key: &[u8], chunks: &[&[u8]]) -> Result<[u8; 32], PqError> {
        if self.ok.get() == 0 {
            return Err(PqError::Hardware);
        }
        self.ok.set(self.ok.get() - 1);
        BoardBackend::new().hmac_sha256(key, chunks)
    }
    fn aead_seal(
        &self,
        _: AeadAlg,
        _: &[u8; 32],
        _: &[u8; 12],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<[u8; 16], PqError> {
        Err(PqError::Unsupported)
    }
    fn aead_open(
        &self,
        _: AeadAlg,
        _: &[u8; 32],
        _: &[u8; 12],
        _: &[u8],
        _: &mut [u8],
        _: &[u8; 16],
    ) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
    fn random(&self, _: &mut [u8]) -> Result<(), PqError> {
        Err(PqError::Unsupported)
    }
}

#[test]
fn hkdf_expand_failure_leaves_no_partial_output() {
    let _g = global();
    let b = FailAfter {
        ok: core::cell::Cell::new(2),
    };
    let mut okm = [0xaau8; 96];
    assert_eq!(
        kdf::hkdf_expand(&b, &[7; 32], b"info", &mut okm),
        Err(PqError::Hardware)
    );
    assert_eq!(
        okm, [0; 96],
        "the two blocks derived before the failure were wiped"
    );
}
