//! Loading user private keys and deriving the S3 secret forms accepted for them.

use crate::bail;
use crate::error::Result;
use base64::Engine;
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::PrivateKey;

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";

fn normalize(text: &str) -> String {
    let t = text.trim();
    // Allow keys pasted into JSON/env with literal "\n" sequences.
    if t.contains("\\n") && !t.contains('\n') {
        t.replace("\\n", "\n")
    } else {
        t.replace("\r\n", "\n")
    }
}

fn from_rsa(key: rsa::RsaPrivateKey) -> Result<PrivateKey> {
    let kp = RsaKeypair::try_from(key).map_err(|e| crate::err!(Config, "invalid RSA key: {e}"))?;
    PrivateKey::new(KeypairData::Rsa(kp), "")
        .map_err(|e| crate::err!(Config, "invalid RSA key: {e}"))
}

/// Parse a private key in OpenSSH format (PEM or its single-line base64 body),
/// or a legacy PKCS#1 / PKCS#8 RSA PEM key.
pub fn parse_private_key(text: &str) -> Result<PrivateKey> {
    let t = normalize(text);
    let key =
        if t.starts_with(OPENSSH_BEGIN) {
            PrivateKey::from_openssh(&t)
                .map_err(|e| crate::err!(Config, "invalid OpenSSH private key: {e}"))?
        } else if t.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            from_rsa(
                rsa::RsaPrivateKey::from_pkcs1_pem(&t)
                    .map_err(|e| crate::err!(Config, "invalid PKCS#1 key: {e}"))?,
            )?
        } else if t.starts_with("-----BEGIN PRIVATE KEY-----") {
            use rsa::pkcs8::DecodePrivateKey;
            from_rsa(rsa::RsaPrivateKey::from_pkcs8_pem(&t).map_err(|e| {
                crate::err!(Config, "invalid PKCS#8 key (only RSA is supported): {e}")
            })?)?
        } else {
            let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
            let raw = base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .map_err(|_| crate::err!(Config, "unrecognized private key format"))?;
            PrivateKey::from_bytes(&raw)
                .map_err(|e| crate::err!(Config, "invalid OpenSSH private key: {e}"))?
        };
    if key.is_encrypted() {
        bail!(
            Config,
            "passphrase-protected private keys are not supported"
        );
    }
    Ok(key)
}

/// The single-line form of an OpenSSH key: its base64 body with no header,
/// footer or line breaks. Convenient to paste as an S3 secret access key.
pub fn single_line(text: &str) -> String {
    let t = normalize(text);
    if t.starts_with("-----BEGIN") {
        t.lines()
            .filter(|l| !l.starts_with("-----"))
            .flat_map(|l| l.chars())
            .filter(|c| !c.is_whitespace())
            .collect()
    } else {
        t.chars().filter(|c| !c.is_whitespace()).collect()
    }
}

/// All the spellings of the key that are accepted as the SigV4 secret.
pub fn secret_forms(text: &str) -> Vec<String> {
    let t = normalize(text);
    let mut out = vec![t.clone(), format!("{t}\n"), single_line(&t)];
    if !t.starts_with("-----BEGIN") {
        let body = single_line(&t);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect();
        let pem = format!("{OPENSSH_BEGIN}\n{}\n{OPENSSH_END}", lines.join("\n"));
        out.push(pem.clone());
        out.push(format!("{pem}\n"));
    }
    // A PEM pasted into a single-line input field (GUI S3 clients) loses its
    // line breaks, or gets them turned into spaces.
    let pem = out
        .iter()
        .find(|s| s.starts_with("-----BEGIN"))
        .cloned()
        .unwrap_or_default();
    let lines: Vec<&str> = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() > 2 {
        out.push(lines.concat());
        out.push(lines.join(" "));
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|s| !s.is_empty() && seen.insert(s.clone()));
    out
}

/// Sign `data` for public key authentication, returning the SSH signature blob.
///
/// RSA is signed here directly (rsa-sha2-512) because ssh-key 0.6's RSA
/// conversion passes the same prime twice and fails validation.
pub fn sign(key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    use ssh_encoding::Encode;
    match key.key_data() {
        KeypairData::Rsa(kp) => {
            use rsa::signature::{SignatureEncoding, Signer};
            let big = |m: &ssh_key::Mpint| -> Result<rsa::BigUint> {
                Ok(rsa::BigUint::from_bytes_be(
                    m.as_positive_bytes()
                        .ok_or_else(|| crate::err!(Config, "invalid RSA key component"))?,
                ))
            };
            let rk = rsa::RsaPrivateKey::from_components(
                big(&kp.public.n)?,
                big(&kp.public.e)?,
                big(&kp.private.d)?,
                vec![big(&kp.private.p)?, big(&kp.private.q)?],
            )
            .map_err(|e| crate::err!(Config, "invalid RSA key: {e}"))?;
            let sig = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rk)
                .sign(data)
                .to_vec();
            let mut w = super::wire::Writer::new();
            w.str("rsa-sha2-512").bytes(&sig);
            Ok(w.buf)
        }
        _ => {
            use signature::Signer;
            let sig: ssh_key::Signature = key
                .try_sign(data)
                .map_err(|e| crate::err!(Config, "signing failed: {e}"))?;
            let mut blob = Vec::new();
            sig.encode(&mut blob)
                .map_err(|e| crate::err!(Internal, "cannot encode signature: {e}"))?;
            Ok(blob)
        }
    }
}

/// The algorithm name used in `publickey` authentication for this key.
pub fn auth_algorithm(key: &PrivateKey) -> String {
    match key.algorithm() {
        ssh_key::Algorithm::Rsa { .. } => "rsa-sha2-512".to_string(),
        a => a.as_str().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAn9lS2ZUuxAh4WtNJFazV+DWGx3N+Ru/nB6BYL7Cw7OwAAAJhoCEO1aAhD
tQAAAAtzc2gtZWQyNTUxOQAAACAn9lS2ZUuxAh4WtNJFazV+DWGx3N+Ru/nB6BYL7Cw7Ow
AAAEAgxfvp1bZoh5njkHKsQvsdwHWyqfJB+4rtJuvZ/KHKBif2VLZlS7ECHha00kVrNX4N
YbHc35G7+cHoFgvsLDs7AAAADnRlc3RAZ2l0aHViMnMzAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn parses_all_forms() {
        let k1 = parse_private_key(ED25519).unwrap();
        let one = single_line(ED25519);
        assert!(!one.contains('\n') && !one.contains('-'));
        let k2 = parse_private_key(&one).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());
        let k3 = parse_private_key(&ED25519.replace('\n', "\\n")).unwrap();
        assert_eq!(k1.public_key(), k3.public_key());
        let forms = secret_forms(ED25519);
        assert!(forms.contains(&one));
        assert!(forms.contains(&ED25519.to_string()));
        // The single-line form reconstructs the canonical PEM as well.
        assert!(secret_forms(&one).contains(&ED25519.to_string()));
        // PEM pasted into a one-line field: line breaks removed or turned into spaces.
        let lines: Vec<&str> = ED25519.trim().lines().collect();
        for pasted in [lines.concat(), lines.join(" ")] {
            assert!(forms.contains(&pasted));
            assert!(secret_forms(&one).contains(&pasted));
        }
        assert_eq!(auth_algorithm(&k1), "ssh-ed25519");
        // Signatures verify against the public key.
        let blob = sign(&k1, b"data").unwrap();
        let sig = <ssh_key::Signature as ssh_encoding::Decode>::decode(&mut &blob[..]).unwrap();
        use signature::Verifier;
        k1.public_key().key_data().verify(b"data", &sig).unwrap();
    }

    #[test]
    fn rsa_signing() {
        let rk = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).unwrap();
        let key = from_rsa(rk).unwrap();
        assert_eq!(auth_algorithm(&key), "rsa-sha2-512");
        let blob = sign(&key, b"data").unwrap();
        let sig = <ssh_key::Signature as ssh_encoding::Decode>::decode(&mut &blob[..]).unwrap();
        assert_eq!(sig.algorithm().as_str(), "rsa-sha2-512");
        use signature::Verifier;
        key.public_key().key_data().verify(b"data", &sig).unwrap();
    }
}
