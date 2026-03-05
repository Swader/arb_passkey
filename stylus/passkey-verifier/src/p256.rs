use stylus_sdk::{
    alloy_primitives::{Address, address},
    call::static_call,
    prelude::Call,
    stylus_core::Host,
};

pub const RIP7212_PRECOMPILE: Address = address!("0000000000000000000000000000000000000100");

pub fn verify_precompile(
    vm: &impl Host,
    message_hash: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    pub_key_x: &[u8; 32],
    pub_key_y: &[u8; 32],
) -> bool {
    let mut input = [0u8; 160];
    input[0..32].copy_from_slice(message_hash);
    input[32..64].copy_from_slice(r);
    input[64..96].copy_from_slice(s);
    input[96..128].copy_from_slice(pub_key_x);
    input[128..160].copy_from_slice(pub_key_y);

    match static_call(vm, Call::new(), RIP7212_PRECOMPILE, &input) {
        Ok(output) => output
            == [
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
        Err(_) => false,
    }
}
