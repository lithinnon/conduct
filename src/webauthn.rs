use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    pub username: String,
    pub credential_id: Vec<u8>,
    pub public_key_sec1: [u8; 65],
    pub label: String,
}

impl AuthorizedKey {
    pub fn format_line(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.username,
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(self.public_key_sec1),
            self.label
        )
    }

    pub fn credential_id_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.credential_id)
    }
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
}

/// Parse `/etc/conduct/webauthn_keys` formatted as:
/// `<username>:<credential_id_b64url>:<pubkey_sec1_b64url>:<label>`
pub fn parse_authorized_keys(content: &str) -> Result<Vec<AuthorizedKey>, String> {
    let mut keys = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.splitn(4, ':').collect();
        if parts.len() < 3 {
            return Err(format!(
                "Invalid webauthn_keys entry on line {}: expected at least 3 ':'-separated fields",
                idx + 1
            ));
        }

        let username = parts[0].trim();
        if username.is_empty() {
            return Err(format!("Empty username on line {}", idx + 1));
        }

        let credential_id = URL_SAFE_NO_PAD
            .decode(parts[1].trim())
            .map_err(|e| format!("Invalid credential ID base64url on line {}: {}", idx + 1, e))?;
        if credential_id.is_empty() {
            return Err(format!("Empty credential ID on line {}", idx + 1));
        }

        let pubkey_bytes = URL_SAFE_NO_PAD
            .decode(parts[2].trim())
            .map_err(|e| format!("Invalid public key base64url on line {}: {}", idx + 1, e))?;
        let public_key_sec1: [u8; 65] = pubkey_bytes.try_into().map_err(|_| {
            format!(
                "Invalid public key length on line {}: expected 65-byte uncompressed SEC1 P-256 point",
                idx + 1
            )
        })?;

        VerifyingKey::from_sec1_bytes(&public_key_sec1)
            .map_err(|e| format!("Invalid P-256 public key on line {}: {}", idx + 1, e))?;

        let label = parts.get(3).map(|s| s.trim()).unwrap_or("phone").to_string();

        keys.push(AuthorizedKey {
            username: username.to_string(),
            credential_id,
            public_key_sec1,
            label,
        });
    }

    Ok(keys)
}

pub fn load_authorized_keys(path: &Path) -> Result<Vec<AuthorizedKey>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    parse_authorized_keys(&content)
}

pub fn verify_client_data(
    client_data_json: &[u8],
    expected_type: &str,
    expected_challenge: &[u8],
    expected_origin: &str,
) -> Result<(), String> {
    let parsed: ClientDataJson = serde_json::from_slice(client_data_json)
        .map_err(|e| format!("Invalid clientDataJSON: {}", e))?;

    if parsed.typ != expected_type {
        return Err(format!(
            "Unexpected WebAuthn clientData type: got '{}', expected '{}'",
            parsed.typ, expected_type
        ));
    }

    let decoded_challenge = URL_SAFE_NO_PAD
        .decode(parsed.challenge.as_bytes())
        .map_err(|e| format!("Invalid challenge encoding in clientDataJSON: {}", e))?;
    if decoded_challenge.as_slice() != expected_challenge {
        return Err("WebAuthn challenge mismatch".to_string());
    }

    if parsed.origin != expected_origin {
        return Err(format!(
            "WebAuthn origin mismatch: got '{}', expected '{}'",
            parsed.origin, expected_origin
        ));
    }

    Ok(())
}

/// Parse and verify a WebAuthn registration (`navigator.credentials.create`) response,
/// returning `(credential_id, uncompressed_sec1_p256_pubkey)`.
pub fn parse_attestation_registration(
    attestation_object: &[u8],
    client_data_json: &[u8],
    expected_challenge: &[u8],
    expected_rp_id: &str,
    expected_origin: &str,
) -> Result<(Vec<u8>, [u8; 65]), String> {
    verify_client_data(
        client_data_json,
        "webauthn.create",
        expected_challenge,
        expected_origin,
    )?;

    let cbor_val: ciborium::value::Value = ciborium::de::from_reader(attestation_object)
        .map_err(|e| format!("Invalid CBOR attestationObject: {}", e))?;

    let map = cbor_val
        .as_map()
        .ok_or_else(|| "attestationObject is not a CBOR map".to_string())?;

    let auth_data = map
        .iter()
        .find_map(|(k, v)| match k.as_text() {
            Some("authData") => v.as_bytes(),
            _ => None,
        })
        .ok_or_else(|| "attestationObject missing authData".to_string())?;

    if auth_data.len() < 55 {
        return Err(format!(
            "authData too short for attestedCredentialData: {} bytes",
            auth_data.len()
        ));
    }

    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        return Err("RP ID hash mismatch in registration authData".to_string());
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err("User Presence (UP) flag not set in registration authData".to_string());
    }
    if (flags & FLAG_AT) == 0 {
        return Err("Attested credential data (AT) flag not set in registration authData".to_string());
    }

    // Bytes 37..53: AAGUID (16 bytes), Bytes 53..55: credentialIdLength (big-endian u16)
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_id_end = 55 + cred_id_len;
    if auth_data.len() <= cred_id_end {
        return Err("authData truncated before COSE public key".to_string());
    }

    let credential_id = auth_data[55..cred_id_end].to_vec();
    let cose_bytes = &auth_data[cred_id_end..];

    let cose_val: ciborium::value::Value = ciborium::de::from_reader(cose_bytes)
        .map_err(|e| format!("Invalid COSE_Key CBOR: {}", e))?;
    let cose_map = cose_val
        .as_map()
        .ok_or_else(|| "COSE_Key is not a CBOR map".to_string())?;

    let mut kty: Option<i128> = None;
    let mut alg: Option<i128> = None;
    let mut crv: Option<i128> = None;
    let mut x_coord: Option<&Vec<u8>> = None;
    let mut y_coord: Option<&Vec<u8>> = None;

    for (k, v) in cose_map {
        let Some(key_int) = k.as_integer().map(i128::from) else {
            continue;
        };
        match key_int {
            1 => kty = v.as_integer().map(i128::from),
            3 => alg = v.as_integer().map(i128::from),
            -1 => crv = v.as_integer().map(i128::from),
            -2 => x_coord = v.as_bytes(),
            -3 => y_coord = v.as_bytes(),
            _ => {}
        }
    }

    if kty != Some(2) || alg != Some(-7) || crv != Some(1) {
        return Err(format!(
            "Unsupported COSE_Key parameters (expected EC2/ES256/P-256: kty=2, alg=-7, crv=1; got kty={:?}, alg={:?}, crv={:?})",
            kty, alg, crv
        ));
    }

    let x = x_coord
        .ok_or_else(|| "COSE_Key missing X coordinate (-2)".to_string())?;
    let y = y_coord
        .ok_or_else(|| "COSE_Key missing Y coordinate (-3)".to_string())?;
    if x.len() != 32 || y.len() != 32 {
        return Err(format!(
            "Invalid P-256 coordinate lengths: x={}, y={}",
            x.len(),
            y.len()
        ));
    }

    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(x);
    sec1[33..65].copy_from_slice(y);

    VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|e| format!("Invalid P-256 point in COSE_Key: {}", e))?;

    Ok((credential_id, sec1))
}

/// Verify a WebAuthn assertion (`navigator.credentials.get`) against a registered ES256 key.
/// Enforces both User Presence (UP) and User Verification (UV) so biometric/PIN is required.
pub fn verify_assertion(
    key: &AuthorizedKey,
    authenticator_data: &[u8],
    client_data_json: &[u8],
    signature_der: &[u8],
    expected_challenge: &[u8],
    expected_rp_id: &str,
    expected_origin: &str,
) -> Result<(), String> {
    verify_client_data(
        client_data_json,
        "webauthn.get",
        expected_challenge,
        expected_origin,
    )?;

    if authenticator_data.len() < 37 {
        return Err(format!(
            "authenticatorData too short: {} bytes",
            authenticator_data.len()
        ));
    }

    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if authenticator_data[..32] != expected_rp_hash[..] {
        return Err("RP ID hash mismatch in authenticatorData".to_string());
    }

    let flags = authenticator_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err("User Presence (UP) flag missing".to_string());
    }
    if (flags & FLAG_UV) == 0 {
        return Err("User Verification (UV) flag missing (biometric/PIN required)".to_string());
    }

    let client_data_hash = Sha256::digest(client_data_json);
    let mut signed_data = Vec::with_capacity(authenticator_data.len() + 32);
    signed_data.extend_from_slice(authenticator_data);
    signed_data.extend_from_slice(&client_data_hash);

    let verifying_key = VerifyingKey::from_sec1_bytes(&key.public_key_sec1)
        .map_err(|e| format!("Invalid stored public key: {}", e))?;
    let signature = Signature::from_der(signature_der)
        .map_err(|e| format!("Invalid DER signature: {}", e))?;

    verifying_key
        .verify(&signed_data, &signature)
        .map_err(|e| format!("Signature verification failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::value::Value;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;

    fn test_signing_key() -> SigningKey {
        // Deterministic test scalar for hermetic unit tests
        let scalar = [0x42u8; 32];
        SigningKey::from_bytes(&scalar.into()).unwrap()
    }

    fn build_client_data(typ: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        serde_json::json!({
            "type": typ,
            "challenge": URL_SAFE_NO_PAD.encode(challenge),
            "origin": origin,
            "crossOrigin": false
        })
        .to_string()
        .into_bytes()
    }

    fn build_auth_data(rp_id: &str, flags: u8, extra: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        out.push(flags);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(extra);
        out
    }

    #[test]
    fn test_parse_and_format_authorized_keys() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let sec1: [u8; 65] = point.as_bytes().try_into().unwrap();

        let key = AuthorizedKey {
            username: "nnon".to_string(),
            credential_id: vec![1, 2, 3, 4, 5],
            public_key_sec1: sec1,
            label: "pixel".to_string(),
        };

        let line = key.format_line();
        let content = format!("# comment\n\n{}\n", line);
        let parsed = parse_authorized_keys(&content).unwrap();
        assert_eq!(parsed, vec![key]);
    }

    #[test]
    fn test_registration_and_assertion_roundtrip() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let x = point.x().unwrap().to_vec();
        let y = point.y().unwrap().to_vec();

        let rp_id = "lunar-qualia.tail569dcc.ts.net";
        let origin = "https://lunar-qualia.tail569dcc.ts.net";
        let challenge = [0x11u8; 32];
        let cred_id = vec![0xaa, 0xbb, 0xcc, 0xdd];

        let cose_key = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-7).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (Value::Integer((-2).into()), Value::Bytes(x)),
            (Value::Integer((-3).into()), Value::Bytes(y)),
        ]);
        let mut cose_bytes = Vec::new();
        ciborium::ser::into_writer(&cose_key, &mut cose_bytes).unwrap();

        let mut extra = Vec::new();
        extra.extend_from_slice(&[0u8; 16]); // AAGUID
        extra.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        extra.extend_from_slice(&cred_id);
        extra.extend_from_slice(&cose_bytes);

        let reg_auth_data = build_auth_data(rp_id, FLAG_UP | FLAG_AT, &extra);
        let attestation = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("authData".into()), Value::Bytes(reg_auth_data)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::ser::into_writer(&attestation, &mut att_bytes).unwrap();

        let reg_client_data = build_client_data("webauthn.create", &challenge, origin);
        let (parsed_cred_id, parsed_sec1) =
            parse_attestation_registration(&att_bytes, &reg_client_data, &challenge, rp_id, origin)
                .unwrap();
        assert_eq!(parsed_cred_id, cred_id);

        let key = AuthorizedKey {
            username: "nnon".to_string(),
            credential_id: parsed_cred_id,
            public_key_sec1: parsed_sec1,
            label: "phone".to_string(),
        };

        // Now sign an assertion
        let assert_challenge = [0x22u8; 32];
        let assert_auth_data = build_auth_data(rp_id, FLAG_UP | FLAG_UV, &[]);
        let assert_client_data = build_client_data("webauthn.get", &assert_challenge, origin);

        let mut signed = Vec::new();
        signed.extend_from_slice(&assert_auth_data);
        signed.extend_from_slice(&Sha256::digest(&assert_client_data));
        let sig: Signature = sk.sign(&signed);
        let sig_der = sig.to_der();

        verify_assertion(
            &key,
            &assert_auth_data,
            &assert_client_data,
            sig_der.as_bytes(),
            &assert_challenge,
            rp_id,
            origin,
        )
        .unwrap();

        // Negative checks: missing UV flag
        let no_uv_auth_data = build_auth_data(rp_id, FLAG_UP, &[]);
        let err = verify_assertion(
            &key,
            &no_uv_auth_data,
            &assert_client_data,
            sig_der.as_bytes(),
            &assert_challenge,
            rp_id,
            origin,
        )
        .unwrap_err();
        assert!(err.contains("User Verification"));

        // Negative check: wrong challenge
        let err = verify_assertion(
            &key,
            &assert_auth_data,
            &assert_client_data,
            sig_der.as_bytes(),
            &[0x99u8; 32],
            rp_id,
            origin,
        )
        .unwrap_err();
        assert!(err.contains("challenge mismatch"));

        // Negative check: wrong origin
        let err = verify_assertion(
            &key,
            &assert_auth_data,
            &assert_client_data,
            sig_der.as_bytes(),
            &assert_challenge,
            rp_id,
            "https://evil.example",
        )
        .unwrap_err();
        assert!(err.contains("origin mismatch"));

        // Negative check: wrong RP ID
        let err = verify_assertion(
            &key,
            &assert_auth_data,
            &assert_client_data,
            sig_der.as_bytes(),
            &assert_challenge,
            "wrong.ts.net",
            origin,
        )
        .unwrap_err();
        assert!(err.contains("RP ID hash mismatch"));
    }
}
