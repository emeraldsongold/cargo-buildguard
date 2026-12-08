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
