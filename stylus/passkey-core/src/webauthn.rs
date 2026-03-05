extern crate alloc;

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::base64url::encode_no_pad;

pub const TYPE_PROPERTY: &[u8] = b"\"type\":\"webauthn.get\"";

const MIN_AUTH_DATA_LEN: usize = 37;
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;

#[derive(Debug, PartialEq, Eq)]
pub enum WebAuthnError {
    AuthenticatorDataTooShort,
    UserNotPresent,
    UserVerificationRequired,
    InvalidBackupFlags,
    InvalidTypeProperty,
    InvalidChallengeProperty,
}

pub fn validate_authenticator_data(
    authenticator_data: &[u8],
    require_user_verification: bool,
) -> Result<(), WebAuthnError> {
    if authenticator_data.len() < MIN_AUTH_DATA_LEN {
        return Err(WebAuthnError::AuthenticatorDataTooShort);
    }

    let flags = authenticator_data[32];

    if (flags & FLAG_UP) == 0 {
        return Err(WebAuthnError::UserNotPresent);
    }

    if require_user_verification && (flags & FLAG_UV) == 0 {
        return Err(WebAuthnError::UserVerificationRequired);
    }

    if (flags & FLAG_BE) == 0 && (flags & FLAG_BS) != 0 {
        return Err(WebAuthnError::InvalidBackupFlags);
    }

    Ok(())
}

pub fn validate_client_data(
    client_data_json: &[u8],
    challenge: &[u8; 32],
    challenge_index: usize,
    type_index: usize,
) -> Result<(), WebAuthnError> {
    if !contains_at(client_data_json, type_index, TYPE_PROPERTY) {
        return Err(WebAuthnError::InvalidTypeProperty);
    }

    let expected_challenge = expected_challenge_property(challenge);
    if !contains_at(client_data_json, challenge_index, &expected_challenge) {
        return Err(WebAuthnError::InvalidChallengeProperty);
    }

    Ok(())
}

pub fn expected_challenge_property(challenge: &[u8; 32]) -> Vec<u8> {
    let challenge_b64 = encode_no_pad(challenge);
    let mut property = Vec::with_capacity(14 + challenge_b64.len() + 1);
    property.extend_from_slice(b"\"challenge\":\"");
    property.extend_from_slice(challenge_b64.as_bytes());
    property.push(b'\"');
    property
}

pub fn compute_message_hash(authenticator_data: &[u8], client_data_json: &[u8]) -> [u8; 32] {
    let client_hash = Sha256::digest(client_data_json);
    let mut message_input = Vec::with_capacity(authenticator_data.len() + 32);
    message_input.extend_from_slice(authenticator_data);
    message_input.extend_from_slice(&client_hash);

    let digest = Sha256::digest(message_input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn contains_at(haystack: &[u8], offset: usize, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let Some(end) = offset.checked_add(needle.len()) else {
        return false;
    };

    if end > haystack.len() {
        return false;
    }

    haystack[offset..end] == *needle
}

#[cfg(test)]
mod tests {
    use super::{
        WebAuthnError, compute_message_hash, contains_at, expected_challenge_property,
        validate_authenticator_data, validate_client_data,
    };

    fn auth_data_with_flags(flags: u8) -> [u8; 37] {
        let mut data = [0u8; 37];
        data[32] = flags;
        data
    }

    #[test]
    fn auth_data_flag_checks() {
        let too_short = [0u8; 36];
        assert_eq!(
            validate_authenticator_data(&too_short, false),
            Err(WebAuthnError::AuthenticatorDataTooShort)
        );

        assert_eq!(
            validate_authenticator_data(&auth_data_with_flags(0), false),
            Err(WebAuthnError::UserNotPresent)
        );

        assert_eq!(
            validate_authenticator_data(&auth_data_with_flags(0x01), true),
            Err(WebAuthnError::UserVerificationRequired)
        );

        assert_eq!(
            validate_authenticator_data(&auth_data_with_flags(0x11), false),
            Err(WebAuthnError::InvalidBackupFlags)
        );

        assert!(validate_authenticator_data(&auth_data_with_flags(0x0D), true).is_ok());
    }

    #[test]
    fn client_data_property_checks() {
        let challenge = [0x11u8; 32];
        let expected = expected_challenge_property(&challenge);
        let mut client = b"{\"type\":\"webauthn.get\",".to_vec();
        let challenge_index = client.len();
        client.extend_from_slice(&expected);
        client.push(b'}');
        let type_index = 1;

        assert!(validate_client_data(&client, &challenge, challenge_index, type_index).is_ok());
        assert_eq!(
            validate_client_data(&client, &challenge, challenge_index + 1, type_index),
            Err(WebAuthnError::InvalidChallengeProperty)
        );
    }

    #[test]
    fn contains_at_bounds() {
        assert!(contains_at(b"abcdef", 2, b"cd"));
        assert!(!contains_at(b"abcdef", 5, b"cd"));
    }

    #[test]
    fn message_hash_changes_with_inputs() {
        let auth = auth_data_with_flags(0x01);
        let h1 = compute_message_hash(&auth, b"{}");
        let h2 = compute_message_hash(&auth, b"{\"a\":1}");
        assert_ne!(h1, h2);
    }
}
