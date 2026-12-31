//! `.env` parsing and serialization.
//!
//! Supported syntax (the common subset of dotenv, docker and python-dotenv):
//! - blank lines and `# comments`;
//! - optional `export ` prefix;
//! - `KEY=value` (unquoted: trimmed, ends at ` #`);
//! - `KEY='literal'` (no escapes, may span lines);
//! - `KEY="escaped"` (`\n \r \t \" \\ \$`, may span lines).
//!
//! Variable interpolation (`${OTHER}`) is deliberately not performed.

use crate::names::check_secret_name;
use crate::{CoreError, Result};
use zeroize::Zeroizing;

/// One parsed `KEY=value` pair.
pub struct Pair {
    /// Variable name.
    pub key: String,
    /// Value, zeroed on drop.
    pub value: Zeroizing<String>,
}

fn err(line: usize, msg: &str) -> CoreError {
    CoreError::Invalid(format!(".env line {line}: {msg}"))
}

/// Parse `.env` content. Later duplicates override earlier ones, like most loaders.
pub fn parse(input: &str) -> Result<Vec<Pair>> {
    let mut out: Vec<Pair> = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut line = 1;

    let skip_ws = |i: &mut usize| {
        while *i < chars.len() && (chars[*i] == ' ' || chars[*i] == '\t') {
            *i += 1;
        }
    };

    while i < chars.len() {
        skip_ws(&mut i);
        if i >= chars.len() {
            break;
        }
        match chars[i] {
            '\n' => {
                line += 1;
                i += 1;
                continue;
            }
            '\r' => {
                i += 1;
                continue;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        let start_line = line;

        // Key (with optional `export ` prefix).
        let key_start = i;
        while i < chars.len() && !matches!(chars[i], '=' | ' ' | '\t' | '\n' | '\r') {
            i += 1;
        }
        let mut key: String = chars[key_start..i].iter().collect();
        // `export KEY=…` is a prefix, but `export=…` (or `export =…`) defines
        // a variable literally named `export`.
        if key == "export" {
            let mut j = i;
            skip_ws(&mut j);
            if j < chars.len() && j > i && !matches!(chars[j], '=' | '\n' | '\r') {
                i = j;
                let k2 = i;
                while i < chars.len() && !matches!(chars[i], '=' | ' ' | '\t' | '\n' | '\r') {
                    i += 1;
                }
                key = chars[k2..i].iter().collect();
            }
        }
        skip_ws(&mut i);
        if i >= chars.len() || chars[i] != '=' {
            return Err(err(start_line, "expected KEY=value"));
        }
        i += 1;
        // Never echo the offending text: a malformed line may be part of a
        // secret (e.g. an unquoted multi-line PEM key).
        check_secret_name(&key).map_err(|_| err(start_line, "invalid variable name"))?;
        skip_ws(&mut i);

        let mut value = Zeroizing::new(String::new());
        if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
            let quote = chars[i];
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                if c == quote {
                    closed = true;
                    i += 1;
                    break;
                }
                if c == '\n' {
                    line += 1;
                }
                if quote == '"' && c == '\\' && i + 1 < chars.len() {
                    let n = chars[i + 1];
                    match n {
                        'n' => value.push('\n'),
                        'r' => value.push('\r'),
                        't' => value.push('\t'),
                        '"' | '\\' | '$' | '\'' => value.push(n),
                        '\n' => {
                            line += 1;
                        }
                        other => {
                            value.push('\\');
                            value.push(other);
                        }
                    }
                    i += 2;
                    continue;
                }
                value.push(c);
                i += 1;
            }
            if !closed {
                return Err(err(start_line, "unterminated quoted value"));
            }
            // Only whitespace or a comment may follow the closing quote.
            skip_ws(&mut i);
            if i < chars.len() && chars[i] == '#' {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            if i < chars.len() && !matches!(chars[i], '\n' | '\r') {
                return Err(err(line, "unexpected characters after closing quote"));
            }
        } else {
            while i < chars.len() && chars[i] != '\n' {
                // ` #` starts an inline comment in unquoted values.
                if chars[i] == '#' && (value.is_empty() || value.ends_with(' ') || value.ends_with('\t')) {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                    break;
                }
                value.push(chars[i]);
                i += 1;
            }
            let trimmed = Zeroizing::new(value.trim_end_matches(['\r', ' ', '\t']).to_string());
            value = trimmed;
        }
        crate::names::check_value(&value).map_err(|e| err(start_line, &e.to_string()))?;

        if let Some(existing) = out.iter_mut().find(|p| p.key == key) {
            existing.value = value;
        } else {
            out.push(Pair { key, value });
        }
    }
    Ok(out)
}

/// Serialize as `.env`, always double-quoted so any value round-trips.
pub fn to_dotenv<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for (k, v) in pairs {
        out.push_str(k);
        out.push_str("=\"");
        for c in v.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '$' => out.push_str("\\$"),
                c => out.push(c),
            }
        }
        out.push_str("\"\n");
    }
    out
}

/// Serialize as POSIX shell `export` lines (single-quoted).
pub fn to_shell<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    for (k, v) in pairs {
        out.push_str("export ");
        out.push_str(k);
        out.push_str("='");
        out.push_str(&v.replace('\'', "'\\''"));
        out.push_str("'\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn kv(s: &str) -> Vec<(String, String)> {
        parse(s).unwrap().into_iter().map(|p| (p.key, p.value.to_string())).collect()
    }

    #[test]
    fn basic_forms() {
        let got = kv(r#"
# comment
A=1
export B = two words   # trailing comment
C='single #not comment'
D="line\nbreak \"q\" \$HOME"
E=
F=url#fragment
G= # only a comment
"#);
        assert_eq!(
            got,
            vec![
                ("A".into(), "1".into()),
                ("B".into(), "two words".into()),
                ("C".into(), "single #not comment".into()),
                ("D".into(), "line\nbreak \"q\" $HOME".into()),
                ("E".into(), "".into()),
                ("F".into(), "url#fragment".into()),
                ("G".into(), "".into()),
            ]
        );
    }

    #[test]
    fn multiline_quoted() {
        let got = kv("KEY=\"-----BEGIN-----\nabc\n-----END-----\"\nNEXT=1\n");
        assert_eq!(got[0].1, "-----BEGIN-----\nabc\n-----END-----");
        assert_eq!(got[1], ("NEXT".into(), "1".into()));
    }

    #[test]
    fn crlf_and_duplicates() {
        let got = kv("A=1\r\nA=2\r\n");
        assert_eq!(got, vec![("A".into(), "2".into())]);
    }

    /// Found by cargo-fuzz: a variable named `export` must round-trip.
    #[test]
    fn variable_named_export() {
        assert_eq!(kv("  export       export      =B"), vec![("export".into(), "B".into())]);
        assert_eq!(kv("export=1\nexport = 2"), vec![("export".into(), "2".into())]);
        let text = to_dotenv([("export", "B")]);
        assert_eq!(kv(&text), vec![("export".into(), "B".into())]);
        assert_eq!(kv("export A=1"), vec![("A".into(), "1".into())]);
    }

    #[test]
    fn errors_do_not_echo_content() {
        let e = parse("KEY=-----BEGIN-----\nMIIEv+QIB/ADAN=Bgkq\n").err().unwrap().to_string();
        assert!(!e.contains("MIIE"), "{e}");
    }

    #[test]
    fn errors_have_line_numbers() {
        let e = parse("A=1\nnot a pair\n").err().unwrap().to_string();
        assert!(e.contains("line 2"), "{e}");
        assert!(parse("A=\"open").is_err());
        assert!(parse("1A=x").is_err());
        assert!(parse("A=\"x\" junk").is_err());
    }

    proptest! {
        #[test]
        fn dotenv_roundtrip(values in proptest::collection::vec("[^\u{0}]{0,40}", 1..6)) {
            let pairs: Vec<(String, String)> =
                values.iter().enumerate().map(|(i, v)| (format!("K{i}"), v.clone())).collect();
            let text = to_dotenv(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())));
            prop_assert_eq!(kv(&text), pairs);
        }

        #[test]
        fn parse_never_panics(s in "\\PC{0,200}") {
            let _ = parse(&s);
        }
    }
}
