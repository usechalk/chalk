//! Persistence-layer tests that span both drivers: the conformance checks
//! tying `formal/tla/RepositoryAtomicity.tla` and `formal/tla/DriverParity.tla`
//! to the code, and the regression tests for the bugs those specs found.
//!
//! Several checks read the driver *source*: "is this method one statement, or
//! a transaction whose first read locks the row?" is a property of the code as
//! written, and deriving it from the text is what keeps a hand-maintained
//! table in `repository.rs` honest when someone edits a method body.

mod absence;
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
    sql_literals_at(body).into_iter().map(|(_, s)| s).collect()
}

/// [`sql_literals`] with each literal's byte offset in `body`.
fn sql_literals_at(body: &str) -> Vec<(usize, String)> {
    const KEYWORDS: [&str; 6] = ["SELECT", "INSERT", "UPDATE", "DELETE", "SET LOCAL", "WITH"];
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(q) = body[offset..].find('"') {
        let start = offset + q + 1;
        let bytes = body.as_bytes();
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'"' {
            if bytes[end] == b'\\' {
                end += 1;
            }
            end += 1;
        }
        let lit = &body[start..end.min(body.len())];
        let collapsed = lit
            .replace("\\\n", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if KEYWORDS.iter().any(|k| collapsed.starts_with(k)) {
            out.push((start, collapsed));
        }
        offset = (end + 1).min(body.len());
    }
    out
}

/// The first SQL statement `fn name` executes: its first SQL literal, or —
/// when a call to another function of `src` comes first (a `lock_*` helper,
/// say) — that function's first statement.
pub(crate) fn first_statement(src: &str, name: &str) -> Option<String> {
    let body = fn_body(src, name);
    let literal = sql_literals_at(body).into_iter().next();
    let helper = top_level_fns(src)
        .into_iter()
        .filter(|f| f != name)
        // Only helpers that themselves run SQL (`lock_item_stock`, not
        // `datetime_to_str`), and only names defined once.
        .filter(|f| {
            src.matches(&format!("fn {f}(")).count() + src.matches(&format!("fn {f}<")).count() == 1
                && statement_calls(fn_body(src, f)) > 0
        })
        .filter_map(|f| {
            let call = format!("{f}(");
            body.match_indices(&call)
                .find(|(i, _)| {
                    let before = body[..*i].chars().next_back();
                    !matches!(before, Some(c) if c.is_alphanumeric() || c == '_')
                        && !body[..*i].ends_with("fn ")
                })
                .map(|(i, _)| (i, f))
        })
        .min_by_key(|(i, _)| *i);
    match (literal, helper) {
        (Some((li, sql)), Some((hi, _))) if li < hi => Some(sql),
        (_, Some((_, f))) => first_statement(src, &f),
        (Some((_, sql)), None) => Some(sql),
        (None, None) => None,
    }
}

/// How many SQL statements `body` issues directly.
pub(crate) fn statement_calls(body: &str) -> usize {
    [
        "sqlx::query(",
        "sqlx::query_as(",
        "sqlx::query_scalar(",
        "dyn_query(",
    ]
    .iter()
    .map(|call| body.matches(call).count())
    .sum()
}

/// Names of the free functions defined at the top level of `src`.
fn top_level_fns(src: &str) -> Vec<String> {
    src.lines()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("async fn ")
                .or_else(|| line.strip_prefix("fn "))
                .or_else(|| line.strip_prefix("pub(crate) fn "))
                .or_else(|| line.strip_prefix("pub(crate) async fn "))?;
            let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_'))?;
            Some(rest[..end].to_string())
        })
        .collect()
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
