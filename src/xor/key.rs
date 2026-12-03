//! XOR key scoring and candidacy detection.
//!
//! Pure functions for evaluating whether a string looks like an XOR encryption key
//! and scoring it as a candidate. Used by the auto-detection pipeline.

/// Check if a string is a good XOR key candidate based on entropy.
/// Malware often uses high-entropy keys like "Moz&Wie;#t/6T!2y" or "12GWAPCT1F0I1S14".
///
/// `entropy` must be pre-computed by the caller via `bytes::entropy`.
pub(super) fn is_good_xor_key_candidate(s: &str, entropy: f64) -> bool {
    let len = s.len();

    // Length between 15-32 characters (typical for XOR keys)
    if !(15..=32).contains(&len) {
        return false;
    }

    // Must be ASCII
    if !s.is_ascii() {
        return false;
    }

    // Reject strings with underscores (typically not used in XOR keys)
    if s.contains('_') {
        return false;
    }

    // Reject obvious legitimate strings that aren't XOR keys
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.contains("apple")
        || lower.contains("software")
        || lower.contains("signing")
        || lower.contains("certification")
        || lower.contains("authority")
        || lower.contains("directory")
        || lower.contains("cycle")
        || lower.contains("invalid")
        || lower.contains("error")
        || lower.contains("fail")
        || lower.contains("unknown")
        || lower.contains(" %s")
        || lower.contains(" %d")
        || lower.contains("%x")
    {
        return false;
    }

    // A message in words is text the binary prints, never a key: libc's
    // "Required key not available" auto-detected as one, and its smeared
    // copies over zero padding scored as five suspicious paths.
    if is_phrase(s) {
        return false;
    }

    // High entropy threshold: > 3.5 bits per byte
    // This catches keys like "Moz&Wie;#t/6T!2y" (entropy ~4.0)
    // and "12GWAPCT1F0I1S14" (entropy ~3.5)
    // but filters out low-entropy patterns
    if entropy < 3.5 {
        return false;
    }

    // Check for variety in character types (not just numbers, not just letters)
    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let has_special = s.chars().any(|c| !c.is_ascii_alphanumeric());

    // Good keys typically have at least 2 different character types
    let type_count = [has_upper, has_lower, has_digit, has_special]
        .iter()
        .filter(|&&x| x)
        .count();

    if type_count < 2 {
        return false;
    }

    // A genuine XOR key draws its entropy from digit or symbol bytes; every
    // real-world example does (e.g. "Moz&Wie;#t/6T!2y", "12GWAPCT1F0I1S14").
    // A string of only ASCII letters — even mixed case — is overwhelmingly a
    // plaintext identifier such as a .NET metadata name ("WrapNonExceptionThrows",
    // "RuntimeCompatibilityAttribute"), not a key. Using one as a cycling key
    // smears the binary into printable garbage and fabricates XOR findings.
    if !has_digit && !has_special {
        return false;
    }

    // Reject sequential patterns (like "abcdefghijklmnopqrstuvwxyz")
    let bytes = s.as_bytes();
    let sequential_count = bytes
        .windows(3)
        .filter(|w| w[0].wrapping_add(1) == w[1] && w[1].wrapping_add(1) == w[2])
        .count();
    // Reject if more than 20% sequential
    sequential_count * 5 <= bytes.len()
}

/// Whether `s` is three or more words of letters, at least two of them
/// lowercase: a sentence or message, as in "Inappropriate ioctl for device".
fn is_phrase(s: &str) -> bool {
    let words: Vec<&str> = s.split(' ').collect();
    let word = |w: &&str| {
        let w = w.trim_end_matches([',', '.', ';', ':', '!', '?']);
        !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphabetic() || b == b'\'')
    };
    words.len() >= 3
        && words.iter().all(word)
        && words
            .iter()
            .filter(|w| w.starts_with(|c: char| c.is_ascii_lowercase()))
            .count()
            >= 2
}

/// Score a candidate string as a potential XOR key.
/// Higher scores indicate better XOR key candidates.
/// Good XOR keys typically have:
/// - Low character repetition (no character appears too many times)
/// - High character diversity (uses many different characters)
/// - High entropy (random-looking)
///
/// `entropy` must be pre-computed by the caller to avoid redundant calculation
/// (callers that already ran `is_good_xor_key_candidate` already computed it).
pub(super) fn score_xor_key_candidate(s: &str, entropy: f64) -> u32 {
    let mut score = 0u32;

    // Bonus for length (32-char keys are ideal)
    let len = s.len();
    if len == 32 {
        score += 100;
    } else if len >= 24 {
        score += 80;
    } else if len >= 20 {
        score += 60;
    } else if len >= 15 {
        score += 40;
    }

    // Calculate character frequency - good keys have low repetition
    let mut char_freq = [0u32; 256];
    for &byte in s.as_bytes() {
        char_freq[usize::from(byte)] += 1;
    }

    // Bonus for diversity: penalize if any character appears too often
    let max_freq = *char_freq.iter().max().unwrap_or(&1);
    let unique_chars = char_freq.iter().filter(|&&f| f > 0).count();

    // Max frequency should be low for good keys
    if max_freq <= 2 {
        score += 80; // Excellent - no character repeats more than twice
    } else if max_freq <= 3 {
        score += 60;
    } else if max_freq <= 4 {
        score += 40;
    } else if max_freq <= 5 {
        score += 20;
    }
    // else: penalize heavily for high repetition

    // Bonus for unique character count (good keys use many different chars)
    if unique_chars >= 20 {
        score += 60;
    } else if unique_chars >= 15 {
        score += 40;
    } else if unique_chars >= 12 {
        score += 20;
    }

    // Bonus for high entropy
    if entropy >= 4.5 {
        score += 50;
    } else if entropy >= 4.0 {
        score += 40;
    } else if entropy >= 3.5 {
        score += 20;
    }

    score
}

#[cfg(test)]
mod tests {
    use super::is_good_xor_key_candidate;
    use crate::bytes::entropy;

    fn is_candidate(s: &str) -> bool {
        is_good_xor_key_candidate(s, entropy(s.as_bytes()))
    }

    #[test]
    fn rejects_plaintext_dotnet_identifiers() {
        // Pure-letter PascalCase metadata names must never be treated as XOR keys;
        // doing so smears the binary into printable garbage tagged `xor`.
        assert!(!is_candidate("WrapNonExceptionThrows"));
        assert!(!is_candidate("RuntimeCompatibilityAttribute"));
        assert!(!is_candidate("XmlSerializationWriter"));
    }

    #[test]
    fn accepts_real_xor_keys() {
        // Real-world keys carry entropy from digit or symbol bytes.
        assert!(is_candidate("Moz&Wie;#t/6T!2y"));
        assert!(is_candidate("12GWAPCT1F0I1S14"));
        assert!(is_candidate("fYztZORL5VNS7nCUH1ktn5UoJ8VSgaf"));
    }
}
