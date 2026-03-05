extern crate alloc;

use alloc::string::String;

const URL_SAFE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url-encode bytes without '=' padding.
pub fn encode_no_pad(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));

    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(URL_SAFE_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(URL_SAFE_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(URL_SAFE_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(URL_SAFE_TABLE[(n & 0x3f) as usize] as char);
        i += 3;
    }

    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(URL_SAFE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(URL_SAFE_TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(URL_SAFE_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(URL_SAFE_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(URL_SAFE_TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }

    out
}

#[cfg(test)]
mod tests {
    use super::encode_no_pad;

    #[test]
    fn test_base64url_vectors() {
        assert_eq!(encode_no_pad(b""), "");
        assert_eq!(encode_no_pad(b"f"), "Zg");
        assert_eq!(encode_no_pad(b"fo"), "Zm8");
        assert_eq!(encode_no_pad(b"foo"), "Zm9v");
        assert_eq!(encode_no_pad(b"foob"), "Zm9vYg");
        assert_eq!(encode_no_pad(b"fooba"), "Zm9vYmE");
        assert_eq!(encode_no_pad(b"foobar"), "Zm9vYmFy");
    }
}
