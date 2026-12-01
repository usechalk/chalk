//! Persistence-layer tests that span both drivers: the conformance checks
//! tying `formal/tla/RepositoryAtomicity.tla` and `formal/tla/DriverParity.tla`
//! to the code, and the regression tests for the bugs those specs found.
//!
//! Several checks read the driver *source*: "is this method one statement, or
//! a transaction whose first read locks the row?" is a property of the code as
//! written, and deriving it from the text is what keeps a hand-maintained
//! table in `repository.rs` honest when someone edits a method body.

mod atomicity;
mod parity;
mod upserts;

/// The production half of a driver file: everything before its unit tests.
pub(crate) fn production(src: &str) -> &str {
    src.split("\n#[cfg(test)]\nmod tests").next().unwrap_or(src)
}

/// The full text of the function `name` in `src` — its signature through its
/// closing brace. Panics (failing the test) when there is not exactly one.
pub(crate) fn fn_body<'a>(src: &'a str, name: &str) -> &'a str {
    let starts: Vec<usize> = [format!("fn {name}("), format!("fn {name}<")]
        .iter()
        .flat_map(|pat| src.match_indices(pat.as_str()).map(|(i, _)| i))
        .collect();
    assert_eq!(
        starts.len(),
        1,
        "expected exactly one `fn {name}` in the scanned source, found {}",
        starts.len()
    );
    let start = starts[0];
    let open = start + src[start..].find('{').expect("function has a body");
    let end = close_of(src, open).unwrap_or_else(|| panic!("unbalanced braces in `fn {name}`"));
    &src[start..=end]
}

/// Index of the `}` matching the `{` at `open`, skipping string, raw-string
/// and char literals and comments, so a `{` inside SQL text cannot unbalance
/// the count.
fn close_of(src: &str, open: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'r' if bytes.get(i + 1) == Some(&b'#') || bytes.get(i + 1) == Some(&b'"') => {
                let mut hashes = 0;
                let mut j = i + 1;
                while bytes.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    let closing = format!("\"{}", "#".repeat(hashes));
                    i = j + 1 + src[j + 1..].find(&closing)? + closing.len() - 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'\'' if bytes.get(i + 2) == Some(&b'\'') || bytes.get(i + 1) == Some(&b'\\') => {
                // A char literal ('{', '\n'); a lifetime has no closing quote.
                i += if bytes[i + 1] == b'\\' { 3 } else { 2 };
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Every SQL string literal in `body`, in order, whitespace-collapsed.
pub(crate) fn sql_literals(body: &str) -> Vec<String> {
    const KEYWORDS: [&str; 6] = ["SELECT", "INSERT", "UPDATE", "DELETE", "SET LOCAL", "WITH"];
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(q) = rest.find('"') {
        let after = &rest[q + 1..];
        let mut end = 0;
        let bytes = after.as_bytes();
        while end < bytes.len() && bytes[end] != b'"' {
            if bytes[end] == b'\\' {
                end += 1;
            }
            end += 1;
        }
        let lit = &after[..end.min(after.len())];
        let collapsed = lit
            .replace("\\\n", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if KEYWORDS.iter().any(|k| collapsed.trim_start().starts_with(k)) {
            out.push(collapsed);
        }
        rest = &after[(end + 1).min(after.len())..];
    }
    out
}

#[test]
fn fn_body_finds_one_function_and_skips_braces_in_literals() {
    let src = "fn a() { let s = \"{ not a brace\"; let c = '{'; }\n\
               fn b<'x>(v: &'x str) -> &'x str { if true { v } else { v } }\n";
    assert_eq!(
        fn_body(src, "a"),
        "fn a() { let s = \"{ not a brace\"; let c = '{'; }"
    );
    assert!(fn_body(src, "b").ends_with("else { v } }"));
}

#[test]
fn sql_literals_keeps_only_statements_in_order() {
    let body = r#"q("SELECT 1 FROM t WHERE a = ?1"); log("hello"); q("UPDATE t SET a = 1")"#;
    assert_eq!(
        sql_literals(body),
        vec!["SELECT 1 FROM t WHERE a = ?1", "UPDATE t SET a = 1"]
    );
}
