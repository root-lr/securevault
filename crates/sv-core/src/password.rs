//! Master password policy.
//!
//! Deliberately simple and explainable: length first, then variety. A long
//! passphrase of plain words passes; a short "P@ssw0rd!" does not.

/// Minimum accepted length.
pub const MIN_LEN: usize = 12;

const COMMON: &[&str] = &[
    "password",
    "passw0rd",
    "123456",
    "qwerty",
    "azerty",
    "letmein",
    "welcome",
    "admin",
    "iloveyou",
    "monkey",
    "dragon",
    "secret",
    "motdepasse",
    "securevault",
];

/// Check a candidate master password. Returns a human-readable reason when
/// it is too weak.
pub fn check(pw: &str) -> Result<(), String> {
    let len = pw.chars().count();
    if len < MIN_LEN {
        return Err(format!("too short ({len} characters, at least {MIN_LEN} required)"));
    }
    let lower = pw.to_lowercase();
    if let Some(w) = COMMON.iter().find(|w| lower.contains(*w)) {
        if len < 20 {
            return Err(format!("contains the common word '{w}'"));
        }
    }
    let first = pw.chars().next().unwrap_or_default();
    if pw.chars().all(|c| c == first) {
        return Err("a single repeated character".into());
    }
    let distinct = {
        let mut v: Vec<char> = pw.chars().collect();
        v.sort_unstable();
        v.dedup();
        v.len()
    };
    if distinct < 6 {
        return Err("too few distinct characters".into());
    }
    if len < 16 {
        let classes = [
            pw.chars().any(|c| c.is_lowercase()),
            pw.chars().any(|c| c.is_uppercase()),
            pw.chars().any(|c| c.is_ascii_digit()),
            pw.chars().any(|c| !c.is_alphanumeric()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if classes < 3 {
            return Err("under 16 characters: mix at least 3 of lowercase, uppercase, digits, symbols".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn policy() {
        assert!(check("short").is_err());
        assert!(check("aaaaaaaaaaaaaaaa").is_err());
        assert!(check("Password123456!").is_err());
        assert!(check("abcabcabcabc").is_err());
        assert!(check("onlylowercase12").is_err());
        assert!(check("Tr0mbone-Lagune").is_ok());
        assert!(check("cheval agrafe batterie correcte").is_ok());
    }
}
