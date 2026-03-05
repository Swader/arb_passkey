#![cfg_attr(not(any(test, feature = "export-abi")), no_main)]
#![cfg_attr(feature = "contract-client-gen", allow(unused_imports))]

extern crate alloc;

mod p256;

use alloy_sol_types::sol;
use passkey_core::{der, p256 as p256_core, webauthn};
use stylus_sdk::{alloy_primitives::B256, prelude::*};

sol! {
    #[derive(Debug, AbiType)]
    struct WebAuthnAuth {
        bytes authenticator_data;
        bytes client_data_json;
        uint256 challenge_index;
        uint256 type_index;
        bytes signature;
    }
}

#[storage]
#[entrypoint]
pub struct PasskeyVerifier;

#[public]
impl PasskeyVerifier {
    /// Verify a WebAuthn assertion against a stored secp256r1 public key.
    pub fn verify(
        &self,
        challenge: B256,
        require_user_verification: bool,
        auth: WebAuthnAuth,
        pub_key_x: B256,
        pub_key_y: B256,
    ) -> bool {
        let challenge_index = match usize::try_from(auth.challenge_index) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let type_index = match usize::try_from(auth.type_index) {
            Ok(v) => v,
            Err(_) => return false,
        };

        let mut challenge_bytes = [0u8; 32];
        challenge_bytes.copy_from_slice(challenge.as_ref());

        if webauthn::validate_authenticator_data(&auth.authenticator_data, require_user_verification)
            .is_err()
        {
            return false;
        }

        if webauthn::validate_client_data(
            &auth.client_data_json,
            &challenge_bytes,
            challenge_index,
            type_index,
        )
        .is_err()
        {
            return false;
        }

        let parts = match der::parse_ecdsa_der(&auth.signature) {
            Ok(parts) => parts,
            Err(_) => return false,
        };

        if !p256_core::is_valid_scalar(&parts.r) {
            return false;
        }
        let canonical_s = match p256_core::canonicalize_s(&parts.s) {
            Some(s) => s,
            None => return false,
        };

        let mut pub_x = [0u8; 32];
        pub_x.copy_from_slice(pub_key_x.as_ref());

        let mut pub_y = [0u8; 32];
        pub_y.copy_from_slice(pub_key_y.as_ref());

        let message_hash =
            webauthn::compute_message_hash(&auth.authenticator_data, &auth.client_data_json);

        p256::verify_precompile(
            self.vm(),
            &message_hash,
            &parts.r,
            &canonical_s,
            &pub_x,
            &pub_y,
        )
    }
}
