// Created & Architected by Shishir Vats | AEGIS-ZK SP1 Nitro Verifier (v5.3 Hardened 48-Byte SHA-384 P-384)
#![no_main]
sp1_zkvm::entrypoint!(main);

use alloy_primitives::{Address, FixedBytes, U256};
use alloy_sol_types::{sol, SolValue};
use ciborium::value::Value;
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

// Official AWS Nitro Enclaves Root-G1 Certificate SHA-256 Fingerprint
const AWS_NITRO_ROOT_G1_SHA256: [u8; 32] = [
    0x64, 0x1a, 0x03, 0x21, 0xa3, 0xe2, 0x44, 0xef,
    0xe4, 0x56, 0x46, 0x31, 0x95, 0xd6, 0x06, 0x31,
    0x7e, 0xd7, 0xcd, 0xcc, 0x3c, 0x17, 0x56, 0xe0,
    0x98, 0x93, 0xf3, 0xc6, 0x8f, 0x79, 0xbb, 0x5b,
];

// OID 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

sol! {
    struct AttestationPublicValues {
        address pubKeyEnclave;
        bytes32 pcr0High;
        bytes16 pcr0Low;
        bytes32 certSerial;
        uint64 attestationTimestamp;
        uint64 minCertNotBefore;
        uint64 maxCertNotAfter;
        uint256 boundChainId;
        address boundRegistry;
    }
}

pub fn main() {
    let cose_bytes: Vec<u8> = sp1_zkvm::io::read_vec();
    let pub_key_enclave: [u8; 20] = sp1_zkvm::io::read();
    let bound_chain_id_bytes: [u8; 32] = sp1_zkvm::io::read();
    let bound_registry: [u8; 20] = sp1_zkvm::io::read();

    let outer: Value = ciborium::de::from_reader(&cose_bytes[..])
        .expect("AEGIS_SP1: invalid outer COSE CBOR");
    let cose_arr = match outer {
        Value::Array(arr) if arr.len() == 4 => arr,
        Value::Tag(_, inner) => match *inner {
            Value::Array(arr) if arr.len() == 4 => arr,
            _ => panic!("AEGIS_SP1: tagged COSE_Sign1 must be a 4-element array"),
        },
        _ => panic!("AEGIS_SP1: outer COSE_Sign1 must be a 4-element array"),
    };

    let protected_bytes = match &cose_arr[0] {
        Value::Bytes(b) => b.clone(),
        _ => panic!("AEGIS_SP1: COSE protected header must be bytes"),
    };
    let payload_bytes = match &cose_arr[2] {
        Value::Bytes(b) => b.clone(),
        _ => panic!("AEGIS_SP1: COSE payload must be bytes"),
    };
    let cose_sig_bytes = match &cose_arr[3] {
        Value::Bytes(b) => b.clone(),
        _ => panic!("AEGIS_SP1: COSE signature must be bytes"),
    };

    assert_cose_es384_protected_header(&protected_bytes);
    assert_wire_canonical_cbor(&payload_bytes);

    let payload_val: Value = ciborium::de::from_reader(&payload_bytes[..])
        .expect("AEGIS_SP1: invalid Nitro attestation CBOR payload");
    let entries = match payload_val {
        Value::Map(m) => m,
        _ => panic!("AEGIS_SP1: Nitro payload must be a CBOR map"),
    };
    let mut pcr0_opt: Option<[u8; 48]> = None;
    let mut timestamp_opt: Option<u64> = None;
    let mut leaf_der_opt: Option<Vec<u8>> = None;
    let mut cabundle_opt: Option<Vec<Vec<u8>>> = None;
    let mut user_data_opt: Option<Vec<u8>> = None;

    for (k, v) in entries {
        if let Value::Text(key_str) = k {
            match key_str.as_str() {
                "timestamp" => {
                    if let Value::Integer(ts_int) = v {
                        let ts_ms: u64 = ts_int
                            .try_into()
                            .expect("AEGIS_SP1: negative attestation timestamp");
                        timestamp_opt = Some(ts_ms / 1000);
                    }
                }
                "pcrs" => {
                    if let Value::Map(pcr_map) = v {
                        for (pk, pv) in pcr_map {
                            if let (Value::Integer(idx), Value::Bytes(pcr_bytes)) = (pk, pv) {
                                let idx_u8: u8 = idx.try_into().unwrap_or(255);
                                if idx_u8 == 0 {
                                    assert_eq!(
                                        pcr_bytes.len(),
                                        48,
                                        "AEGIS_SP1: Nitro SHA-384 PCR0 must be exact 48 bytes"
                                    );
                                    let mut arr = [0u8; 48];
                                    arr.copy_from_slice(&pcr_bytes[..48]);
                                    pcr0_opt = Some(arr);
                                }
                            }
                        }
                    }
                }
                "certificate" => {
                    if let Value::Bytes(der) = v {
                        leaf_der_opt = Some(der);
                    }
                }
                "cabundle" => {
                    if let Value::Array(arr) = v {
                        let mut chain = Vec::with_capacity(arr.len());
                        for item in arr {
                            if let Value::Bytes(der) = item {
                                chain.push(der);
                            }
                        }
                        cabundle_opt = Some(chain);
                    }
                }
                "user_data" => {
                    if let Value::Bytes(ud) = v {
                        user_data_opt = Some(ud);
                    }
                }
                _ => {}
            }
        }
    }

    let pcr0 = pcr0_opt.expect("AEGIS_SP1: missing pcrs in Nitro attestation");
    assert_ne!(pcr0, [0u8; 48], "AEGIS_SP1: debug-mode all-zero 48-byte PCR0 forbidden");

    let mut pcr0_high = [0u8; 32];
    let mut pcr0_low = [0u8; 16];
    pcr0_high.copy_from_slice(&pcr0[..32]);
    pcr0_low.copy_from_slice(&pcr0[32..48]);

    let attestation_timestamp =
        timestamp_opt.expect("AEGIS_SP1: missing timestamp in Nitro attestation");
    let leaf_der = leaf_der_opt.expect("AEGIS_SP1: missing leaf X.509 certificate");
    let cabundle = cabundle_opt.expect("AEGIS_SP1: missing cabundle in Nitro attestation");
    let user_data = user_data_opt.expect("AEGIS_SP1: missing hardware-bound user_data");
    assert!(!cabundle.is_empty(), "AEGIS_SP1: empty cabundle");

    let mut expected_user_data = Vec::with_capacity(72);
    expected_user_data.extend_from_slice(&pub_key_enclave);
    expected_user_data.extend_from_slice(&bound_chain_id_bytes);
    expected_user_data.extend_from_slice(&bound_registry);
    assert_eq!(
        user_data, expected_user_data,
        "AEGIS_SP1: user_data mismatch against (pubKeyEnclave || chainId || registry)"
    );
    let root_hash = Sha256::digest(&cabundle[0]);
    assert_eq!(
        root_hash.as_slice(),
        &AWS_NITRO_ROOT_G1_SHA256,
        "AEGIS_SP1: cabundle does not match official AWS Nitro Root-G1 CA"
    );

    let mut min_not_before: u64 = 0;
    let mut max_not_after: u64 = u64::MAX;

    let (_, root_cert) =
        X509Certificate::from_der(&cabundle[0]).expect("AEGIS_SP1: invalid root DER");
    assert_ca_cert_constraints(&root_cert);
    update_validity_bounds(&root_cert, &mut min_not_before, &mut max_not_after);

    let mut current_issuer_subject = root_cert.subject().as_raw().to_vec();
    let mut current_issuer_vk = VerifyingKey::from_sec1_bytes(
        root_cert.public_key().subject_public_key.data.as_ref(),
    )
    .expect("AEGIS_SP1: invalid root P-384 public key");
    for intermediate_der in cabundle.iter().skip(1) {
        let (_, cert) =
            X509Certificate::from_der(intermediate_der).expect("AEGIS_SP1: invalid intermediate DER");
        assert_eq!(
            cert.issuer().as_raw(),
            current_issuer_subject.as_slice(),
            "AEGIS_SP1: intermediate issuer != parent subject"
        );
        assert_ca_cert_constraints(&cert);
        verify_x509_p384_signature(&cert, &current_issuer_vk);
        update_validity_bounds(&cert, &mut min_not_before, &mut max_not_after);

        current_issuer_subject = cert.subject().as_raw().to_vec();
        current_issuer_vk = VerifyingKey::from_sec1_bytes(
            cert.public_key().subject_public_key.data.as_ref(),
        )
        .expect("AEGIS_SP1: invalid intermediate P-384 public key");
    }

    let (_, leaf_cert) =
        X509Certificate::from_der(&leaf_der).expect("AEGIS_SP1: invalid leaf X.509 DER");
    assert_eq!(
        leaf_cert.issuer().as_raw(),
        current_issuer_subject.as_slice(),
        "AEGIS_SP1: leaf issuer != intermediate subject"
    );
    assert!(!leaf_cert.is_ca(), "AEGIS_SP1: leaf cert must not be CA");
    verify_x509_p384_signature(&leaf_cert, &current_issuer_vk);
    update_validity_bounds(&leaf_cert, &mut min_not_before, &mut max_not_after);

    let leaf_vk = VerifyingKey::from_sec1_bytes(
        leaf_cert.public_key().subject_public_key.data.as_ref(),
    )
    .expect("AEGIS_SP1: invalid leaf P-384 public key");

    let sig_structure = Value::Array(vec![
        Value::Text("Signature1".to_string()),
        Value::Bytes(protected_bytes),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload_bytes),
    ]);
    let mut to_be_signed = Vec::new();
    ciborium::ser::into_writer(&sig_structure, &mut to_be_signed)
        .expect("AEGIS_SP1: failed to serialize COSE Sig_structure");

    let cose_sig =
        Signature::from_slice(&cose_sig_bytes).expect("AEGIS_SP1: invalid COSE P-384 signature");
    leaf_vk
        .verify(&to_be_signed, &cose_sig)
        .expect("AEGIS_SP1: COSE_Sign1 P-384 signature verification failed");

    let serial_hash = Sha256::digest(leaf_cert.raw_serial());
    let mut cert_serial = [0u8; 32];
    cert_serial.copy_from_slice(&serial_hash);

    let public_values = AttestationPublicValues {
        pubKeyEnclave: Address::from(pub_key_enclave),
        pcr0High: FixedBytes::from(pcr0_high),
        pcr0Low: FixedBytes::from(pcr0_low),
        certSerial: cert_serial.into(),
        attestationTimestamp: attestation_timestamp,
        minCertNotBefore: min_not_before,
        maxCertNotAfter: max_not_after,
        boundChainId: U256::from_be_bytes(bound_chain_id_bytes),
        boundRegistry: Address::from(bound_registry),
    };

    sp1_zkvm::io::commit_slice(&public_values.abi_encode());
}
fn assert_cose_es384_protected_header(protected_bytes: &[u8]) {
    let header_val: Value = ciborium::de::from_reader(protected_bytes)
        .expect("AEGIS_SP1: invalid COSE protected header CBOR");
    let map = match header_val {
        Value::Map(m) => m,
        _ => panic!("AEGIS_SP1: COSE protected header must be a CBOR map"),
    };
    let mut is_es384 = false;
    for (k, v) in map {
        if let (Value::Integer(key_int), Value::Integer(val_int)) = (k, v) {
            let key_i128: i128 = key_int.into();
            let val_i128: i128 = val_int.into();
            if key_i128 == 1 && val_i128 == -35 {
                is_es384 = true;
            }
        }
    }
    assert!(is_es384, "AEGIS_SP1: COSE protected header alg must be ES384 (-35)");
}

fn assert_ca_cert_constraints(cert: &X509Certificate<'_>) {
    assert!(cert.is_ca(), "AEGIS_SP1: CA certificate missing BasicConstraints CA:TRUE");
    let ku = cert
        .key_usage()
        .expect("AEGIS_SP1: invalid KeyUsage extension")
        .expect("AEGIS_SP1: CA certificate missing KeyUsage extension");
    assert!(ku.value.key_cert_sign(), "AEGIS_SP1: CA certificate missing keyCertSign");
}

fn verify_x509_p384_signature(cert: &X509Certificate<'_>, issuer_vk: &VerifyingKey) {
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        OID_ECDSA_WITH_SHA384,
        "AEGIS_SP1: X.509 signature algorithm must be ecdsa-with-SHA384"
    );
    let der_sig = cert.signature_value.data.as_ref();
    let sig = Signature::from_der(der_sig)
        .expect("AEGIS_SP1: X.509 signature is not valid DER ECDSA P-384");
    issuer_vk
        .verify(cert.tbs_certificate.as_ref(), &sig)
        .expect("AEGIS_SP1: X.509 certificate chain signature verification failed");
}

fn update_validity_bounds(cert: &X509Certificate<'_>, min_nb: &mut u64, max_na: &mut u64) {
    let nb_raw = cert.validity().not_before.timestamp();
    let na_raw = cert.validity().not_after.timestamp();
    assert!(nb_raw >= 0 && na_raw >= 0, "AEGIS_SP1: negative X.509 timestamp");
    let nb = nb_raw as u64;
    let na = na_raw as u64;
    if nb > *min_nb {
        *min_nb = nb;
    }
    if na < *max_na {
        *max_na = na;
    }
}

fn assert_wire_canonical_cbor(data: &[u8]) {
    let mut offset = 0usize;
    validate_cbor_item(data, &mut offset);
    assert_eq!(offset, data.len(), "AEGIS_SP1: trailing non-canonical bytes in CBOR payload");
}

fn read_canonical_arg(data: &[u8], offset: &mut usize, addl: u8) -> u64 {
    match addl {
        0..=23 => addl as u64,
        24 => {
            assert!(*offset < data.len(), "AEGIS_SP1: truncated CBOR u8");
            let v = data[*offset] as u64;
            *offset += 1;
            assert!(v >= 24, "AEGIS_SP1: non-canonical 1-byte CBOR integer");
            v
        }
        25 => {
            assert!(*offset + 2 <= data.len(), "AEGIS_SP1: truncated CBOR u16");
            let v = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as u64;
            *offset += 2;
            assert!(v > u8::MAX as u64, "AEGIS_SP1: non-canonical 2-byte CBOR integer");
            v
        }
        26 => {
            assert!(*offset + 4 <= data.len(), "AEGIS_SP1: truncated CBOR u32");
            let v = u32::from_be_bytes([
                data[*offset],
                data[*offset + 1],
                data[*offset + 2],
                data[*offset + 3],
            ]) as u64;
            *offset += 4;
            assert!(v > u16::MAX as u64, "AEGIS_SP1: non-canonical 4-byte CBOR integer");
            v
        }
        27 => {
            assert!(*offset + 8 <= data.len(), "AEGIS_SP1: truncated CBOR u64");
            let v = u64::from_be_bytes([
                data[*offset],
                data[*offset + 1],
                data[*offset + 2],
                data[*offset + 3],
                data[*offset + 4],
                data[*offset + 5],
                data[*offset + 6],
                data[*offset + 7],
            ]);
            *offset += 8;
            assert!(v > u32::MAX as u64, "AEGIS_SP1: non-canonical 8-byte CBOR integer");
            v
        }
        _ => panic!("AEGIS_SP1: indefinite or reserved CBOR additional info forbidden"),
    }
}

fn validate_cbor_item(data: &[u8], offset: &mut usize) {
    assert!(*offset < data.len(), "AEGIS_SP1: unexpected EOF in CBOR");
    let initial = data[*offset];
    *offset += 1;
    let major = initial >> 5;
    let addl = initial & 0x1f;

    match major {
        0 | 1 => {
            let _ = read_canonical_arg(data, offset, addl);
        }
        2 | 3 => {
            let len = read_canonical_arg(data, offset, addl) as usize;
            assert!(*offset + len <= data.len(), "AEGIS_SP1: truncated CBOR byte/text string");
            if major == 3 {
                core::str::from_utf8(&data[*offset..*offset + len])
                    .expect("AEGIS_SP1: invalid UTF-8 in CBOR text string");
            }
            *offset += len;
        }
        4 => {
            let count = read_canonical_arg(data, offset, addl) as usize;
            for _ in 0..count {
                validate_cbor_item(data, offset);
            }
        }
        5 => {
            let count = read_canonical_arg(data, offset, addl) as usize;
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..count {
                let key_start = *offset;
                validate_cbor_item(data, offset);
                let key_bytes = &data[key_start..*offset];
                if let Some(prev) = prev_key {
                    assert!(
                        prev < key_bytes,
                        "AEGIS_SP1: RFC 8949 wire-level duplicate or unsorted CBOR map key"
                    );
                }
                prev_key = Some(key_bytes);
                validate_cbor_item(data, offset);
            }
        }
        6 => {
            let _ = read_canonical_arg(data, offset, addl);
            validate_cbor_item(data, offset);
        }
        7 => {
            assert!(
                matches!(addl, 20 | 21 | 22 | 23 | 25 | 26 | 27),
                "AEGIS_SP1: non-canonical CBOR simple/float value"
            );
            match addl {
                25 => {
                    assert!(*offset + 2 <= data.len(), "AEGIS_SP1: truncated f16");
                    *offset += 2;
                }
                26 => {
                    assert!(*offset + 4 <= data.len(), "AEGIS_SP1: truncated f32");
                    *offset += 4;
                }
                27 => {
                    assert!(*offset + 8 <= data.len(), "AEGIS_SP1: truncated f64");
                    *offset += 8;
                }
                _ => {}
            }
        }
        _ => unreachable!(),
    }
}
