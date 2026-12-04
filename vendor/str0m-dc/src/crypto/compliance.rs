// SPDX-License-Identifier: MIT OR Apache-2.0
//! Known test vectors for the ring crypto of the fork.
//!
//! fileOS fork: the SHA-1, SHA-256 and HMAC-SHA1 parts of upstream's
//! `tests/crypto-compliance.rs`, run on the fork's ring functions. Upstream
//! runs them on the installed `CryptoProvider`, which the fork does not have.
//! The SRTP parts (AES-CM, AES-GCM, the AES ECB rounds) are not here: the
//! fork has no SRTP.

/// Convert an ASCII hex array into a byte array at compile time.
macro_rules! hex_as_bytes {
    ($input:expr) => {{
        const fn from_hex_char(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("Invalid hex character"),
            }
        }

        const INPUT: &[u8] = $input;
        const LEN: usize = INPUT.len();
        const OUTPUT_LEN: usize = LEN / 2;

        const fn convert() -> [u8; OUTPUT_LEN] {
            assert!(LEN % 2 == 0, "Hex string length must be even");

            let mut out = [0u8; OUTPUT_LEN];
            let mut i = 0;
            while i < LEN {
                out[i / 2] = (from_hex_char(INPUT[i]) << 4) | from_hex_char(INPUT[i + 1]);
                i += 2;
            }
            out
        }

        convert()
    }};
}

mod sha1 {
    fn hash(input: &[u8]) -> String {
        super::super::sha1(input)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn test_abc() {
        assert_eq!(
            super::super::sha1(b"abc"),
            hex_as_bytes!(b"a9993e364706816aba3e25717850c26c9cd0d89d")
        );
    }

    #[test]
    fn fips_180_vectors() {
        assert_eq!(hash(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(hash(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            hash(&[b'a'; 1_000_000]),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    #[test]
    fn padding_boundaries() {
        let expected = [
            (55, "c1c8bbdc22796e28c0e15163d20899b65621d65a"),
            (56, "c2db330f6083854c99d4b5bfb6e8f29f201be699"),
            (63, "03f09f5b158a7a8cdad920bddc29b81c18a551f5"),
            (64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"),
            (65, "11655326c708d70319be2610e8a57d9a5b959d3b"),
        ];
        for (len, digest) in expected {
            assert_eq!(hash(&vec![b'a'; len]), digest, "length {len}");
        }
    }
}

mod sha256 {
    fn verify_test_vector(input: &[u8], expected: &[u8; 32]) {
        let hash = super::super::sha256(input);
        assert_eq!(hash, *expected);
    }

    #[test]
    fn test_hello_world() {
        verify_test_vector(
            b"hello world",
            &hex_as_bytes!(b"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"),
        );
    }

    #[test]
    fn test_empty() {
        // SHA-256 of "" - NIST test vector
        verify_test_vector(
            b"",
            &hex_as_bytes!(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        );
    }

    #[test]
    fn test_abc() {
        // SHA-256 of "abc" - NIST test vector
        verify_test_vector(
            b"abc",
            &hex_as_bytes!(b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        );
    }
}

mod sha1_hmac {
    fn verify_test_vector(key: &[u8], payloads: &[&[u8]], expected: &[u8; 20]) {
        use str0m_proto::Sha1HmacProvider;
        let hmac = super::super::SHA1_HMAC.sha1_hmac(key, payloads);
        assert_eq!(hmac, *expected);
    }

    #[test]
    fn test_rfc2202_test_case_1() {
        verify_test_vector(
            &[0x0b; 20],
            &[b"Hi There"],
            &hex_as_bytes!(b"b617318655057264e28bc0b6fb378c8ef146be00"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_2() {
        verify_test_vector(
            b"Jefe",
            &[b"what do ya want for nothing?"],
            &hex_as_bytes!(b"effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_3() {
        verify_test_vector(
            &[0xaa; 20],
            &[&[0xddu8; 50]],
            &hex_as_bytes!(b"125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_4() {
        verify_test_vector(
            &[
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                24, 25,
            ],
            &[&[0xcdu8; 50]],
            &hex_as_bytes!(b"4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_5() {
        verify_test_vector(
            &[0x0c; 20],
            &[b"Test With Truncation"],
            &hex_as_bytes!(b"4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_6() {
        verify_test_vector(
            &[0xaa; 80],
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
            &hex_as_bytes!(b"aa4ae5e15272d00e95705637ce8a3b55ed402112"),
        );
    }

    #[test]
    fn test_rfc2202_test_case_7() {
        verify_test_vector(
            &[0xaa; 80],
            &[
                b"Test Using Larger Than Block-Size Key and Larger ",
                b"Than One Block-Size Data",
            ],
            &hex_as_bytes!(b"e8e99d0f45237d786d6bbaa7965c7808bbff1a91"),
        );
    }
}
