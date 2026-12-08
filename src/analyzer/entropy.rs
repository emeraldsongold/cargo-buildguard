//! Helpers for identifying high-entropy payload data.
/// Compute Shannon entropy in bits per byte.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}
/// Return whether a string resembles padded or unpadded base64.
pub fn looks_like_base64(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}
/// Return whether a string resembles a long hexadecimal payload.
pub fn looks_like_hex(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Detect the same base64, hex, and entropy shapes without building a whitespace-stripped copy.
pub fn looks_like_payload(s: &str) -> bool {
    let mut counts = [0usize; 256];
    let mut compact_len = 0usize;
    let mut base64 = true;
    let mut hex = true;
    for (offset, ch) in s.char_indices() {
        for byte in &s.as_bytes()[offset..offset + ch.len_utf8()] {
            counts[*byte as usize] += 1;
        }
        if ch.is_whitespace() {
            continue;
        }
        compact_len += ch.len_utf8();
        if ch.is_ascii() {
            let byte = ch as u8;
            base64 &=
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_');
            hex &= byte.is_ascii_hexdigit();
        } else {
            base64 = false;
            hex = false;
        }
    }
    if compact_len < 64 {
        return false;
    }
    if base64 || hex {
        return true;
    }
    if s.contains(' ') || s.is_empty() {
        return false;
    }
    let size = s.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = *count as f64 / size;
            -probability * probability.log2()
        })
        .sum::<f64>()
        >= 4.2
}
