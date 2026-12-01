//! # chalk-formal: keeping the TLA+ specs and the Rust code honest with each other
//!
//! Every behavioural module in Chalk is modelled by a TLA+ specification in
//! `formal/tla/`, and TLC model-checks each one in CI (`scripts/tla-check.sh`).
//! A model that has drifted from the code it describes certifies nothing, so
//! each spec writes its load-bearing facts (the set of statuses, the allowed
//! transitions, a retry limit) as *literal* definitions, and a Rust test loads
//! the spec through this crate and asserts the code agrees:
//!
//! ```ignore
//! let spec = chalk_formal::Spec::load("TicketLifecycle");
//! spec.assert_strings("Statuses", TicketStatus::ALL.iter().map(|s| s.as_str()));
//! spec.assert_relation(
//!     "Transitions",
//!     TicketStatus::ALL.iter().copied(),
//!     |s| s.as_str(),
//!     |from, to| from.can_transition_to(*to),
//! );
//! ```
//!
//! Change the code without the spec, or the spec without the code, and that
//! test fails. `scripts/formal-coverage-lint.sh` makes such a test mandatory:
//! a spec that no Rust test loads fails CI.
//!
//! ## What counts as a literal definition
//!
//! A top-level `Name == <expr>` whose right-hand side is built only from
//! strings, integers, `TRUE`/`FALSE`, sets `{..}`, tuples `<<..>>`, records
//! `[field |-> ..]` and integer ranges `a..b`. Anything else (an operator, a
//! reference to another definition) is rejected with an error that says so,
//! because silently evaluating half an expression would make the comparison
//! meaningless. The definition must live in the named module itself, not in a
//! module it `EXTENDS`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// A value read from a literal TLA+ definition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
    /// `<<a, b, ...>>`: TLA+ tuples and sequences share a syntax.
    Tuple(Vec<Value>),
    Set(BTreeSet<Value>),
    Record(BTreeMap<String, Value>),
}

impl Value {
    fn kind(&self) -> &'static str {
        match self {
            Self::Bool(_) => "a boolean",
            Self::Int(_) => "an integer",
            Self::Str(_) => "a string",
            Self::Tuple(_) => "a tuple",
            Self::Set(_) => "a set",
            Self::Record(_) => "a record",
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn join(f: &mut fmt::Formatter<'_>, items: impl Iterator<Item = String>) -> fmt::Result {
            write!(f, "{}", items.collect::<Vec<_>>().join(", "))
        }
        match self {
            Self::Bool(b) => write!(f, "{}", if *b { "TRUE" } else { "FALSE" }),
            Self::Int(i) => write!(f, "{i}"),
            Self::Str(s) => write!(f, "{s:?}"),
            Self::Tuple(items) => {
                write!(f, "<<")?;
                join(f, items.iter().map(ToString::to_string))?;
                write!(f, ">>")
            }
            Self::Set(items) => {
                write!(f, "{{")?;
                join(f, items.iter().map(ToString::to_string))?;
                write!(f, "}}")
            }
            Self::Record(fields) => {
                write!(f, "[")?;
                join(f, fields.iter().map(|(k, v)| format!("{k} |-> {v}")))?;
                write!(f, "]")
            }
        }
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(i: i64) -> Self {
        Self::Int(i)
    }
}

impl From<i32> for Value {
    fn from(i: i32) -> Self {
        Self::Int(i64::from(i))
    }
}

impl From<u32> for Value {
    fn from(i: u32) -> Self {
        Self::Int(i64::from(i))
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Self::Str(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl<A: Into<Value>, B: Into<Value>> From<(A, B)> for Value {
    fn from((a, b): (A, B)) -> Self {
        Self::Tuple(vec![a.into(), b.into()])
    }
}

/// Why a definition could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormalError {
    /// No top-level `Name ==` in the module.
    NotFound { spec: String, def: String },
    /// The definition exists but is not a literal this crate can read.
    NotLiteral {
        spec: String,
        def: String,
        reason: String,
    },
}

impl fmt::Display for FormalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { spec, def } => write!(
                f,
                "TLA+ spec `{spec}` has no top-level definition `{def} ==` \
                 (conformance definitions must be in the module itself, not one it EXTENDS)"
            ),
            Self::NotLiteral { spec, def, reason } => write!(
                f,
                "TLA+ spec `{spec}`: `{def}` is not a literal definition ({reason}); \
                 conformance tests can only read values that are written out in full"
            ),
        }
    }
}

impl std::error::Error for FormalError {}

/// The directory holding every TLA+ spec: `<workspace>/formal/tla`.
pub fn spec_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR is crates/formal; the workspace root is two up.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../formal/tla")
        .components()
        .collect()
}

/// Names of every spec module in [`spec_dir`], sorted.
pub fn spec_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(spec_dir())
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let path = e.path();
                    (path.extension()? == "tla")
                        .then(|| path.file_stem()?.to_str().map(str::to_owned))?
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// One TLA+ module, loaded for conformance checks.
#[derive(Debug, Clone)]
pub struct Spec {
    name: String,
    source: String,
}

impl Spec {
    /// Load `formal/tla/<name>.tla`.
    ///
    /// # Panics
    /// If the file is missing or its `MODULE` header names a different module.
    /// Both are test-setup errors that should stop the test loudly.
    pub fn load(name: &str) -> Self {
        let path = spec_dir().join(format!("{name}.tla"));
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read TLA+ spec {}: {e}", path.display()));
        Self::from_source(name, &source)
    }

    /// Build a spec from text. `load` is what tests of production code use;
    /// this exists so the parser itself can be unit tested without files.
    ///
    /// # Panics
    /// If the source has no `MODULE <name>` header.
    pub fn from_source(name: &str, source: &str) -> Self {
        let declares_module = source.lines().any(|line| {
            let mut words = line
                .split_whitespace()
                .skip_while(|w| w.starts_with("----"));
            words.next() == Some("MODULE") && words.next() == Some(name)
        });
        assert!(
            declares_module,
            "TLA+ source for `{name}` has no `---- MODULE {name} ----` header"
        );
        Self {
            name: name.to_owned(),
            source: source.to_owned(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read a literal definition, or say why it cannot be read.
    pub fn try_value(&self, def: &str) -> Result<Value, FormalError> {
        let body = find_definition(&self.source, def).ok_or_else(|| FormalError::NotFound {
            spec: self.name.clone(),
            def: def.to_owned(),
        })?;
        let not_literal = |reason: String| FormalError::NotLiteral {
            spec: self.name.clone(),
            def: def.to_owned(),
            reason,
        };
        let body = body.map_err(not_literal)?;
        let tokens = tokenize(body).map_err(not_literal)?;
        let mut parser = Parser { tokens, pos: 0 };
        let value = parser.expr().map_err(not_literal)?;
        if let Some(extra) = parser.tokens.get(parser.pos) {
            return Err(not_literal(format!(
                "unexpected `{extra}` after the value; expressions are not evaluated"
            )));
        }
        Ok(value)
    }

    /// Read a literal definition.
    ///
    /// # Panics
    /// With the [`FormalError`] message if it cannot be read.
    pub fn value(&self, def: &str) -> Value {
        self.try_value(def).unwrap_or_else(|e| panic!("{e}"))
    }

    fn expect<T>(&self, def: &str, want: &str, got: Option<T>, value: &Value) -> T {
        got.unwrap_or_else(|| {
            panic!(
                "TLA+ spec `{}`: `{def}` should be {want}, but it is {}: {value}",
                self.name,
                value.kind()
            )
        })
    }

    /// Read an integer definition (`MaxAttempts == 5`).
    pub fn int(&self, def: &str) -> i64 {
        let v = self.value(def);
        let got = match v {
            Value::Int(i) => Some(i),
            _ => None,
        };
        self.expect(def, "an integer", got, &v)
    }

    /// Read a boolean definition.
    pub fn bool(&self, def: &str) -> bool {
        let v = self.value(def);
        let got = match v {
            Value::Bool(b) => Some(b),
            _ => None,
        };
        self.expect(def, "a boolean", got, &v)
    }

    /// Read a set-of-strings definition (`Statuses == {"open", "closed"}`).
    pub fn strings(&self, def: &str) -> BTreeSet<String> {
        let v = self.value(def);
        let got = match &v {
            Value::Set(items) => items
                .iter()
                .map(|i| match i {
                    Value::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .collect::<Option<BTreeSet<_>>>(),
            _ => None,
        };
        self.expect(def, "a set of strings", got, &v)
    }

    /// Read a set of string pairs (`Transitions == {<<"open", "closed">>}`).
    pub fn pairs(&self, def: &str) -> BTreeSet<(String, String)> {
        let v = self.value(def);
        let got = match &v {
            Value::Set(items) => items
                .iter()
                .map(|i| match i {
                    Value::Tuple(t) => match t.as_slice() {
                        [Value::Str(a), Value::Str(b)] => Some((a.clone(), b.clone())),
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<Option<BTreeSet<_>>>(),
            _ => None,
        };
        self.expect(def, "a set of <<string, string>> pairs", got, &v)
    }

    /// Read a mapping from string keys to values, written either as a record
    /// (`[open |-> 0, closed |-> 1]`) or as a set of pairs
    /// (`{<<"open", 0>>, <<"closed", 1>>}`) for keys that are not identifiers.
    pub fn mapping(&self, def: &str) -> BTreeMap<String, Value> {
        let v = self.value(def);
        let got = match &v {
            Value::Record(fields) => Some(fields.clone()),
            Value::Set(items) => items
                .iter()
                .map(|i| match i {
                    Value::Tuple(t) => match t.as_slice() {
                        [Value::Str(k), val] => Some((k.clone(), val.clone())),
                        _ => None,
                    },
                    _ => None,
                })
                .collect::<Option<BTreeMap<_, _>>>()
                .filter(|m| m.len() == items.len()),
            _ => None,
        };
        self.expect(
            def,
            "a record or a set of <<string, value>> pairs with unique keys",
            got,
            &v,
        )
    }

    /// Assert a definition equals a value computed from the code.
    pub fn assert_value(&self, def: &str, actual: impl Into<Value>) {
        let actual = actual.into();
        let spec = self.value(def);
        assert!(
            spec == actual,
            "TLA+ spec `{}` and the code disagree on `{def}`:\n  spec: {spec}\n  code: {actual}",
            self.name
        );
    }

    /// Assert an integer definition equals a constant in the code.
    pub fn assert_int(&self, def: &str, actual: impl Into<i64>) {
        let actual = actual.into();
        let spec = self.int(def);
        assert!(
            spec == actual,
            "TLA+ spec `{}` and the code disagree on `{def}`: spec says {spec}, code says {actual}",
            self.name
        );
    }

    /// Assert a set-of-strings definition equals what the code enumerates.
    pub fn assert_strings<I, S>(&self, def: &str, actual: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let actual: BTreeSet<String> = actual.into_iter().map(Into::into).collect();
        let spec = self.strings(def);
        assert_same_set(&self.name, def, &spec, &actual);
    }

    /// Assert the states for which a code predicate holds are exactly the
    /// spec's set, e.g. `SettledStatuses == {"resolved", "closed"}` against
    /// `TicketStatus::is_settled`.
    pub fn assert_predicate<S, N>(
        &self,
        def: &str,
        all: impl IntoIterator<Item = S>,
        name: impl Fn(&S) -> N,
        holds: impl Fn(&S) -> bool,
    ) where
        N: Into<String>,
    {
        let actual: BTreeSet<String> = all
            .into_iter()
            .filter(|s| holds(s))
            .map(|s| name(&s).into())
            .collect();
        let spec = self.strings(def);
        assert_same_set(&self.name, def, &spec, &actual);
    }

    /// Assert a binary relation in the code (typically "may `from` become
    /// `to`?") is exactly the spec's set of pairs, checked over every pair of
    /// states in `all`.
    pub fn assert_relation<S, N>(
        &self,
        def: &str,
        all: impl IntoIterator<Item = S>,
        name: impl Fn(&S) -> N,
        holds: impl Fn(&S, &S) -> bool,
    ) where
        N: Into<String>,
    {
        let all: Vec<S> = all.into_iter().collect();
        let mut actual = BTreeSet::new();
        for from in &all {
            for to in &all {
                if holds(from, to) {
                    actual.insert((name(from).into(), name(to).into()));
                }
            }
        }
        let spec = self.pairs(def);
        assert_same_set(&self.name, def, &spec, &actual);
    }

    /// Assert a function in the code equals the spec's mapping, e.g. a
    /// `workflow_rank` table written as `Rank == [open |-> 0, ...]`.
    pub fn assert_mapping<S, N, V>(
        &self,
        def: &str,
        all: impl IntoIterator<Item = S>,
        name: impl Fn(&S) -> N,
        f: impl Fn(&S) -> V,
    ) where
        N: Into<String>,
        V: Into<Value>,
    {
        let actual: BTreeMap<String, Value> = all
            .into_iter()
            .map(|s| (name(&s).into(), f(&s).into()))
            .collect();
        let spec = self.mapping(def);
        if spec != actual {
            let keys: BTreeSet<&String> = spec.keys().chain(actual.keys()).collect();
            let diffs: Vec<String> = keys
                .into_iter()
                .filter(|k| spec.get(*k) != actual.get(*k))
                .map(|k| {
                    let show = |v: Option<&Value>| v.map_or("(absent)".into(), Value::to_string);
                    format!(
                        "  {k}: spec {} / code {}",
                        show(spec.get(k)),
                        show(actual.get(k))
                    )
                })
                .collect();
            panic!(
                "TLA+ spec `{}` and the code disagree on `{def}`:\n{}",
                self.name,
                diffs.join("\n")
            );
        }
    }
}

fn assert_same_set<T: Ord + fmt::Debug>(
    spec_name: &str,
    def: &str,
    spec: &BTreeSet<T>,
    actual: &BTreeSet<T>,
) {
    if spec != actual {
        let only_spec: Vec<&T> = spec.difference(actual).collect();
        let only_code: Vec<&T> = actual.difference(spec).collect();
        panic!(
            "TLA+ spec `{spec_name}` and the code disagree on `{def}`:\n  \
             only in the spec: {only_spec:?}\n  only in the code: {only_code:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Definition extraction
// ---------------------------------------------------------------------------

/// Leading words that start a new top-level unit and so end the body of the
/// definition before them.
const BOUNDARY_KEYWORDS: &[&str] = &[
    "VARIABLE",
    "VARIABLES",
    "CONSTANT",
    "CONSTANTS",
    "ASSUME",
    "ASSUMPTION",
    "AXIOM",
    "THEOREM",
    "LEMMA",
    "LOCAL",
    "INSTANCE",
    "EXTENDS",
    "RECURSIVE",
];

/// If `line` begins a top-level definition, return its name and the text
/// after `==`. Parameterised definitions (`Op(x) ==`) return their name with
/// `None` so the caller can reject them clearly.
fn definition_start(line: &str) -> Option<(&str, Option<&str>)> {
    let ident_len = line
        .char_indices()
        .take_while(|(i, c)| c.is_ascii_alphabetic() || *c == '_' || (*i > 0 && c.is_ascii_digit()))
        .count();
    if ident_len == 0 {
        return None;
    }
    let (name, rest) = line.split_at(ident_len);
    let (has_params, rest) = match rest.strip_prefix('(') {
        Some(after) => (true, &after[after.find(')')? + 1..]),
        None => (false, rest),
    };
    let after = rest.trim_start().strip_prefix("==")?;
    // `===` would be a different token; `==` must stand alone.
    if after.starts_with('=') {
        return None;
    }
    Some((name, (!has_params).then_some(after)))
}

fn is_boundary(line: &str) -> bool {
    if line.starts_with("----") || line.starts_with("====") {
        return true;
    }
    let first = line.split_whitespace().next().unwrap_or("");
    BOUNDARY_KEYWORDS.contains(&first) || definition_start(line).is_some()
}

/// The right-hand side of top-level `def ==`: `None` if absent, `Err` if it
/// takes parameters.
fn find_definition<'a>(source: &'a str, def: &str) -> Option<Result<&'a str, String>> {
    let mut offset = 0;
    let mut start: Option<usize> = None;
    for line in source.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        if let Some(body_start) = start {
            if is_boundary(line) {
                return Some(Ok(&source[body_start..line_start]));
            }
            continue;
        }
        if let Some((name, body)) = definition_start(line) {
            if name == def {
                match body {
                    None => return Some(Err("it takes parameters".into())),
                    Some(body) => start = Some(line_start + (line.len() - body.len())),
                }
            }
        }
    }
    start.map(|s| Ok(&source[s..]))
}

// ---------------------------------------------------------------------------
// Tokenizer and parser for literal expressions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(String),
    Int(i64),
    Ident(String),
    LBrace,
    RBrace,
    LAngle,
    RAngle,
    LBracket,
    RBracket,
    MapsTo,
    Comma,
    DotDot,
}

impl fmt::Display for Tok {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str(s) => write!(f, "{s:?}"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Ident(s) => write!(f, "{s}"),
            Self::LBrace => write!(f, "{{"),
            Self::RBrace => write!(f, "}}"),
            Self::LAngle => write!(f, "<<"),
            Self::RAngle => write!(f, ">>"),
            Self::LBracket => write!(f, "["),
            Self::RBracket => write!(f, "]"),
            Self::MapsTo => write!(f, "|->"),
            Self::Comma => write!(f, ","),
            Self::DotDot => write!(f, ".."),
        }
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    let at = |i: usize, s: &str| {
        s.chars()
            .enumerate()
            .all(|(k, c)| chars.get(i + k) == Some(&c))
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if at(i, "\\*") {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if at(i, "(*") {
            let mut depth = 0usize;
            loop {
                if i >= chars.len() {
                    return Err("unterminated (* comment".into());
                }
                if at(i, "(*") {
                    depth += 1;
                    i += 2;
                } else if at(i, "*)") {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == '"' {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err("unterminated string".into()),
                    Some('"') => break,
                    Some('\\') => {
                        let esc = chars.get(i + 1).ok_or("unterminated string")?;
                        s.push(match esc {
                            'n' => '\n',
                            't' => '\t',
                            'r' => '\r',
                            'f' => '\u{c}',
                            other => *other,
                        });
                        i += 2;
                    }
                    Some(ch) => {
                        s.push(*ch);
                        i += 1;
                    }
                }
            }
            i += 1;
            toks.push(Tok::Str(s));
        } else if c.is_ascii_digit()
            || (c == '-' && chars.get(i + 1).is_some_and(char::is_ascii_digit))
        {
            let start = i;
            i += 1;
            while chars.get(i).is_some_and(char::is_ascii_digit) {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            toks.push(Tok::Int(
                text.parse()
                    .map_err(|e| format!("bad integer {text}: {e}"))?,
            ));
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while chars
                .get(i)
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            {
                i += 1;
            }
            toks.push(Tok::Ident(chars[start..i].iter().collect()));
        } else if at(i, "<<") {
            toks.push(Tok::LAngle);
            i += 2;
        } else if at(i, ">>") {
            toks.push(Tok::RAngle);
            i += 2;
        } else if at(i, "|->") {
            toks.push(Tok::MapsTo);
            i += 3;
        } else if at(i, "..") {
            toks.push(Tok::DotDot);
            i += 2;
        } else {
            let tok = match c {
                '{' => Tok::LBrace,
                '}' => Tok::RBrace,
                '[' => Tok::LBracket,
                ']' => Tok::RBracket,
                ',' => Tok::Comma,
                _ => {
                    let snippet: String = chars[i..].iter().take(12).collect();
                    return Err(format!("contains an operator or symbol at `{snippet}`"));
                }
            };
            toks.push(tok);
            i += 1;
        }
    }
    Ok(toks)
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Result<Tok, String> {
        let tok = self.tokens.get(self.pos).cloned().ok_or("ends early")?;
        self.pos += 1;
        Ok(tok)
    }

    fn eat(&mut self, want: &Tok) -> Result<(), String> {
        match self.next()? {
            ref got if got == want => Ok(()),
            got => Err(format!("expected `{want}`, found `{got}`")),
        }
    }

    fn expr(&mut self) -> Result<Value, String> {
        let first = self.primary()?;
        if self.peek() == Some(&Tok::DotDot) {
            self.pos += 1;
            let last = self.primary()?;
            return match (first, last) {
                (Value::Int(a), Value::Int(b)) => Ok(Value::Set((a..=b).map(Value::Int).collect())),
                _ => Err("`..` needs integer bounds".into()),
            };
        }
        Ok(first)
    }

    /// Comma-separated items up to `close`; an immediate `close` is empty.
    fn list<T>(
        &mut self,
        close: &Tok,
        mut item: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let mut items = Vec::new();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(item(self)?);
            match self.next()? {
                Tok::Comma => continue,
                ref t if t == close => return Ok(items),
                got => return Err(format!("expected `,` or `{close}`, found `{got}`")),
            }
        }
    }

    fn primary(&mut self) -> Result<Value, String> {
        match self.next()? {
            Tok::Str(s) => Ok(Value::Str(s)),
            Tok::Int(i) => Ok(Value::Int(i)),
            Tok::Ident(id) if id == "TRUE" => Ok(Value::Bool(true)),
            Tok::Ident(id) if id == "FALSE" => Ok(Value::Bool(false)),
            Tok::Ident(id) => Err(format!("refers to `{id}`")),
            Tok::LBrace => Ok(Value::Set(
                self.list(&Tok::RBrace, Self::expr)?.into_iter().collect(),
            )),
            Tok::LAngle => Ok(Value::Tuple(self.list(&Tok::RAngle, Self::expr)?)),
            Tok::LBracket => {
                let fields = self.list(&Tok::RBracket, |p| {
                    let key = match p.next()? {
                        Tok::Ident(k) => k,
                        got => return Err(format!("expected a field name, found `{got}`")),
                    };
                    p.eat(&Tok::MapsTo)?;
                    Ok((key, p.expr()?))
                })?;
                let count = fields.len();
                let record: BTreeMap<String, Value> = fields.into_iter().collect();
                if record.len() != count {
                    return Err("record repeats a field".into());
                }
                Ok(Value::Record(record))
            }
            got => Err(format!("unexpected `{got}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    const SRC: &str = r#"---------------------------- MODULE Sample ----------------------------
EXTENDS Naturals
(* Statuses a widget passes through. (* nested *) *)
Statuses == {"open", "in_progress",
             "closed"}   \* trailing comment
Transitions ==
    { <<"open", "in_progress">>,
      <<"in_progress", "closed">>,
      <<"open", "closed">> }
Settled == {"closed"}
MaxAttempts == 5
Strict == TRUE
Rank == [open |-> 0, in_progress |-> 1, closed |-> 2]
RankPairs == {<<"open", 0>>, <<"in-progress", 1>>}
Window == 1..3
Empty == {}
Derived == Statuses \ Settled
Op(x) == x + 1
VARIABLE state
Init == state = "open"
=============================================================================
"#;

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum W {
        Open,
        InProgress,
        Closed,
    }

    impl W {
        const ALL: [W; 3] = [W::Open, W::InProgress, W::Closed];
        fn as_str(self) -> &'static str {
            match self {
                W::Open => "open",
                W::InProgress => "in_progress",
                W::Closed => "closed",
            }
        }
        fn can_become(self, to: W) -> bool {
            matches!(
                (self, to),
                (W::Open, W::InProgress) | (W::InProgress, W::Closed) | (W::Open, W::Closed)
            )
        }
    }

    fn spec() -> Spec {
        Spec::from_source("Sample", SRC)
    }

    fn panic_message(f: impl FnOnce()) -> String {
        let err = catch_unwind(AssertUnwindSafe(f)).expect_err("expected a panic");
        err.downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    }

    #[test]
    fn reads_multiline_sets_with_comments() {
        let s = spec();
        assert_eq!(
            s.strings("Statuses"),
            ["open", "in_progress", "closed"]
                .into_iter()
                .map(String::from)
                .collect()
        );
        assert_eq!(s.pairs("Transitions").len(), 3);
    }

    #[test]
    fn reads_scalars_records_and_ranges() {
        let s = spec();
        assert_eq!(s.int("MaxAttempts"), 5);
        assert!(s.bool("Strict"));
        assert_eq!(s.mapping("Rank")["in_progress"], Value::Int(1));
        assert_eq!(s.mapping("RankPairs")["in-progress"], Value::Int(1));
        assert_eq!(
            s.value("Window"),
            Value::Set((1..=3).map(Value::Int).collect())
        );
        assert_eq!(s.value("Empty"), Value::Set(BTreeSet::new()));
    }

    #[test]
    fn rejects_non_literal_definitions_with_a_reason() {
        let s = spec();
        let err = s.try_value("Derived").unwrap_err();
        assert!(matches!(err, FormalError::NotLiteral { .. }), "{err}");
        assert!(err.to_string().contains("operator or symbol"), "{err}");
        let err = s.try_value("Op").unwrap_err();
        assert!(err.to_string().contains("takes parameters"), "{err}");
        let err = s.try_value("Init").unwrap_err();
        assert!(
            err.to_string().contains("refers to `state`") || err.to_string().contains("operator"),
            "{err}"
        );
        assert!(matches!(
            s.try_value("Nope"),
            Err(FormalError::NotFound { .. })
        ));
    }

    #[test]
    fn definition_names_must_match_exactly() {
        // `Settled` must not match a hypothetical `SettledStatuses ==` line and
        // vice versa; `Strict` must not match `StrictMode`.
        let src = "---- MODULE M ----\nStrictMode == FALSE\nStrict == TRUE\n====\n";
        assert!(Spec::from_source("M", src).bool("Strict"));
        assert!(!Spec::from_source("M", src).bool("StrictMode"));
    }

    #[test]
    fn conforming_code_passes_every_assertion() {
        let s = spec();
        s.assert_strings("Statuses", W::ALL.iter().map(|w| w.as_str()));
        s.assert_predicate("Settled", W::ALL, |w| w.as_str(), |w| *w == W::Closed);
        s.assert_relation(
            "Transitions",
            W::ALL,
            |w| w.as_str(),
            |a, b| a.can_become(*b),
        );
        s.assert_mapping(
            "Rank",
            W::ALL,
            |w| w.as_str(),
            |w| W::ALL.iter().position(|x| x == w).map_or(-1, |p| p as i64),
        );
        s.assert_int("MaxAttempts", 5);
        s.assert_value("Strict", true);
    }

    #[test]
    fn drift_fails_and_names_the_difference() {
        let s = spec();
        let msg = panic_message(|| {
            s.assert_relation(
                "Transitions",
                W::ALL,
                |w| w.as_str(),
                |a, b| a.can_become(*b) || (*a == W::Closed && *b == W::Open),
            )
        });
        assert!(
            msg.contains("only in the code") && msg.contains("\"closed\", \"open\""),
            "{msg}"
        );

        let msg = panic_message(|| s.assert_strings("Statuses", ["open", "closed"]));
        assert!(msg.contains("only in the spec: [\"in_progress\"]"), "{msg}");

        let msg = panic_message(|| s.assert_int("MaxAttempts", 6));
        assert!(msg.contains("spec says 5, code says 6"), "{msg}");

        let msg = panic_message(|| s.assert_mapping("Rank", W::ALL, |w| w.as_str(), |_| 0));
        assert!(msg.contains("in_progress: spec 1 / code 0"), "{msg}");
    }

    #[test]
    fn wrong_shape_is_reported_not_coerced() {
        let s = spec();
        let msg = panic_message(|| {
            s.strings("MaxAttempts");
        });
        assert!(
            msg.contains("should be a set of strings, but it is an integer"),
            "{msg}"
        );
    }

    #[test]
    fn header_must_name_the_module() {
        let msg = panic_message(|| {
            Spec::from_source("Other", SRC);
        });
        assert!(msg.contains("MODULE Other"), "{msg}");
    }

    #[test]
    fn spec_dir_points_at_the_workspace_formal_tree() {
        let dir = spec_dir();
        assert!(dir.ends_with("formal/tla"), "{}", dir.display());
        assert!(dir.is_dir(), "{} should exist", dir.display());
    }

    #[test]
    fn every_spec_in_the_tree_has_a_matching_module_header() {
        for name in spec_names() {
            Spec::load(&name);
        }
    }
}
