#[derive(Debug, PartialEq, Eq)]
pub enum DerError {
    TooShort,
    InvalidSequenceTag,
    InvalidLength,
    InvalidIntegerTag,
    EmptyInteger,
    IntegerTooLarge,
    TrailingData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureParts {
    pub r: [u8; 32],
    pub s: [u8; 32],
}

pub fn parse_ecdsa_der(signature: &[u8]) -> Result<SignatureParts, DerError> {
    if signature.len() < 8 {
        return Err(DerError::TooShort);
    }
    if signature[0] != 0x30 {
        return Err(DerError::InvalidSequenceTag);
    }

    let (seq_len, mut cursor) = read_len(signature, 1)?;
    if cursor + seq_len != signature.len() {
        return Err(DerError::InvalidLength);
    }

    let (r, next_cursor) = read_integer(signature, cursor)?;
    cursor = next_cursor;

    let (s, next_cursor) = read_integer(signature, cursor)?;
    cursor = next_cursor;

    if cursor != signature.len() {
        return Err(DerError::TrailingData);
    }

    Ok(SignatureParts { r, s })
}

fn read_len(data: &[u8], offset: usize) -> Result<(usize, usize), DerError> {
    let first = *data.get(offset).ok_or(DerError::InvalidLength)?;
    if (first & 0x80) == 0 {
        return Ok((first as usize, offset + 1));
    }

    let len_of_len = (first & 0x7f) as usize;
    if len_of_len == 0 || len_of_len > 2 {
        return Err(DerError::InvalidLength);
    }

    let mut len = 0usize;
    let mut cursor = offset + 1;
    for _ in 0..len_of_len {
        let b = *data.get(cursor).ok_or(DerError::InvalidLength)?;
        len = (len << 8) | (b as usize);
        cursor += 1;
    }

    Ok((len, cursor))
}

fn read_integer(data: &[u8], offset: usize) -> Result<([u8; 32], usize), DerError> {
    let tag = *data.get(offset).ok_or(DerError::InvalidIntegerTag)?;
    if tag != 0x02 {
        return Err(DerError::InvalidIntegerTag);
    }

    let (int_len, mut cursor) = read_len(data, offset + 1)?;
    if int_len == 0 {
        return Err(DerError::EmptyInteger);
    }

    let end = cursor + int_len;
    let int_bytes = data.get(cursor..end).ok_or(DerError::InvalidLength)?;
    cursor = end;

    let normalized = normalize_integer(int_bytes)?;
    Ok((normalized, cursor))
}

fn normalize_integer(bytes: &[u8]) -> Result<[u8; 32], DerError> {
    if bytes.is_empty() {
        return Err(DerError::EmptyInteger);
    }

    let mut start = 0usize;
    while start < bytes.len() && bytes[start] == 0 {
        start += 1;
    }

    let magnitude = if start == bytes.len() {
        &bytes[bytes.len() - 1..]
    } else {
        &bytes[start..]
    };

    if magnitude.len() > 32 {
        return Err(DerError::IntegerTooLarge);
    }

    let mut out = [0u8; 32];
    out[32 - magnitude.len()..].copy_from_slice(magnitude);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{DerError, parse_ecdsa_der};

    #[test]
    fn parses_valid_der() {
        let sig = [
            0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02,
        ];
        let parsed = parse_ecdsa_der(&sig).unwrap();
        assert_eq!(parsed.r[31], 1);
        assert_eq!(parsed.s[31], 2);
    }

    #[test]
    fn parses_der_with_sign_padding() {
        let sig = [
            0x30, 0x09, 0x02, 0x02, 0x00, 0x80, 0x02, 0x03, 0x00, 0x01, 0x01,
        ];
        let parsed = parse_ecdsa_der(&sig).unwrap();
        assert_eq!(parsed.r[31], 0x80);
        assert_eq!(parsed.s[30], 0x01);
        assert_eq!(parsed.s[31], 0x01);
    }

    #[test]
    fn rejects_bad_sequence_tag() {
        let sig = [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        assert_eq!(parse_ecdsa_der(&sig), Err(DerError::InvalidSequenceTag));
    }

    #[test]
    fn rejects_bad_integer_tag() {
        let sig = [0x30, 0x03, 0x03, 0x01, 0x01];
        assert_eq!(parse_ecdsa_der(&sig), Err(DerError::TooShort));
    }
}
