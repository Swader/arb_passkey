/// secp256r1 order (n)
pub const CURVE_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// floor(n / 2)
pub const HALF_CURVE_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
    0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

pub fn is_valid_scalar(v: &[u8; 32]) -> bool {
    !is_zero(v) && is_less_than(v, &CURVE_ORDER)
}

pub fn is_low_s(v: &[u8; 32]) -> bool {
    is_valid_scalar(v) && is_less_or_equal(v, &HALF_CURVE_ORDER)
}

/// Canonicalize `s` to low-s form. Returns `None` if `s` is out of scalar range.
pub fn canonicalize_s(v: &[u8; 32]) -> Option<[u8; 32]> {
    if !is_valid_scalar(v) {
        return None;
    }

    if is_less_or_equal(v, &HALF_CURVE_ORDER) {
        return Some(*v);
    }

    Some(subtract(&CURVE_ORDER, v))
}

fn is_zero(v: &[u8; 32]) -> bool {
    v.iter().all(|b| *b == 0)
}

fn is_less_than(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    false
}

fn is_less_or_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
    }
    true
}

fn subtract(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;

    for i in (0..32).rev() {
        let ai = a[i] as i16;
        let bi = b[i] as i16 + borrow;

        if ai >= bi {
            out[i] = (ai - bi) as u8;
            borrow = 0;
        } else {
            out[i] = (ai + 256 - bi) as u8;
            borrow = 1;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::{HALF_CURVE_ORDER, CURVE_ORDER, canonicalize_s, is_low_s, is_valid_scalar};

    #[test]
    fn scalar_range_checks() {
        let zero = [0u8; 32];
        assert!(!is_valid_scalar(&zero));

        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(is_valid_scalar(&one));

        assert!(!is_valid_scalar(&CURVE_ORDER));
    }

    #[test]
    fn low_s_checks() {
        let mut half = HALF_CURVE_ORDER;
        assert!(is_low_s(&half));

        for i in (0..32).rev() {
            half[i] = half[i].wrapping_add(1);
            if half[i] != 0 {
                break;
            }
        }
        assert!(!is_low_s(&half));
    }

    #[test]
    fn canonicalize_s_normalizes_high_values() {
        let mut high_s = HALF_CURVE_ORDER;
        for i in (0..32).rev() {
            high_s[i] = high_s[i].wrapping_add(1);
            if high_s[i] != 0 {
                break;
            }
        }
        assert!(!is_low_s(&high_s));

        let normalized = canonicalize_s(&high_s).unwrap();
        assert!(is_low_s(&normalized));
        assert!(is_valid_scalar(&normalized));
    }
}
