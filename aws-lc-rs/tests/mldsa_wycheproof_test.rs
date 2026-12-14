// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0 OR ISC

//! ML-DSA verification tests using Wycheproof vectors (<https://github.com/C2SP/wycheproof>).
//!
//! The data files `tests/data/MLDSA_*_wycheproof_verify.txt` are converted from
//! `testvectors_v1/mldsa_*_verify_test.json`; each file header names the
//! Wycheproof commit and the subset of test cases that was kept. Unlike the
//! ACVP sigVer files, these include malformed hint encodings, signatures that
//! violate the infinity-norm bound on `z`, wrong key and signature lengths, and
//! edge cases in sampling and decomposition.
//!
//! `PUBLIC` is given on the first case of each Wycheproof test group and
//! applies to the following cases until the next `PUBLIC`.

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
use aws_lc_rs::signature::PqdsaVerifier;
use aws_lc_rs::signature::{
    ParsedPublicKey, UnparsedPublicKey, VerificationAlgorithm, ML_DSA_44, ML_DSA_65, ML_DSA_87,
};
use aws_lc_rs::{test, test_file};

// Cases with an empty context, through the stable verification API. Cases with
// a non-empty context are covered by `mldsa_wycheproof_context_test` below.
macro_rules! mldsa_wycheproof_verify_test {
    ($file:literal, $verification:expr) => {
        let mut public_key = Vec::new();
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let tc_id = test_case.consume_usize("TCID");
            if let Some(pk) = test_case.consume_optional_bytes("PUBLIC") {
                public_key = pk;
            }
            let message = test_case.consume_bytes("MESSAGE");
            let context = test_case.consume_bytes("CONTEXT");
            let signature = test_case.consume_bytes("SIGNATURE");
            let expected_result = test_case.consume_bool("RESULT");
            if !context.is_empty() {
                return Ok(());
            }

            let result = $verification.verify_sig(&public_key, &message, &signature);
            assert_eq!(expected_result, result.is_ok(), "tcId {tc_id}");

            let result =
                UnparsedPublicKey::new($verification, &public_key).verify(&message, &signature);
            assert_eq!(expected_result, result.is_ok(), "tcId {tc_id}");

            // A public key of the wrong length must already fail to parse.
            match ParsedPublicKey::new($verification, &public_key) {
                Ok(ppk) => {
                    let result = ppk.verify_sig(&message, &signature);
                    assert_eq!(expected_result, result.is_ok(), "tcId {tc_id}");
                }
                Err(_) => assert!(!expected_result, "tcId {tc_id}: valid public key rejected"),
            }
            Ok(())
        });
    };
}

// Every case, with its context, through `PqdsaVerifier::verify_with_context`.
// This includes the valid 255-byte context and the invalid 256-byte ones.
#[cfg(all(not(feature = "fips"), feature = "unstable"))]
macro_rules! mldsa_wycheproof_context_test {
    ($file:literal, $verification:expr) => {
        let mut public_key = Vec::new();
        test::run(test_file!($file), |section, test_case| {
            assert_eq!(section, "");
            let tc_id = test_case.consume_usize("TCID");
            if let Some(pk) = test_case.consume_optional_bytes("PUBLIC") {
                public_key = pk;
            }
            let message = test_case.consume_bytes("MESSAGE");
            let context = test_case.consume_bytes("CONTEXT");
            let signature = test_case.consume_bytes("SIGNATURE");
            let expected_result = test_case.consume_bool("RESULT");

            let Ok(ppk) = ParsedPublicKey::new($verification, &public_key) else {
                assert!(!expected_result, "tcId {tc_id}: valid public key rejected");
                return Ok(());
            };
            let verifier = PqdsaVerifier::new(&ppk)?;
            let result = verifier.verify_with_context(&message, &context, &signature);
            assert_eq!(expected_result, result.is_ok(), "tcId {tc_id}");
            Ok(())
        });
    };
}

#[test]
fn mldsa_44_wycheproof_verify_test() {
    mldsa_wycheproof_verify_test!("data/MLDSA_44_wycheproof_verify.txt", &ML_DSA_44);
}

#[test]
fn mldsa_65_wycheproof_verify_test() {
    mldsa_wycheproof_verify_test!("data/MLDSA_65_wycheproof_verify.txt", &ML_DSA_65);
}

#[test]
fn mldsa_87_wycheproof_verify_test() {
    mldsa_wycheproof_verify_test!("data/MLDSA_87_wycheproof_verify.txt", &ML_DSA_87);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_44_wycheproof_context_test() {
    mldsa_wycheproof_context_test!("data/MLDSA_44_wycheproof_verify.txt", &ML_DSA_44);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_65_wycheproof_context_test() {
    mldsa_wycheproof_context_test!("data/MLDSA_65_wycheproof_verify.txt", &ML_DSA_65);
}

#[cfg(all(not(feature = "fips"), feature = "unstable"))]
#[test]
fn mldsa_87_wycheproof_context_test() {
    mldsa_wycheproof_context_test!("data/MLDSA_87_wycheproof_verify.txt", &ML_DSA_87);
}
