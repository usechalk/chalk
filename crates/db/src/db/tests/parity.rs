//! `formal/tla/DriverParity.tla` against the drivers and the migrations.
//!
//! Every fact the spec states is derived here from the thing itself — the
//! driver source and the migration files — rather than from a list someone
//! has to remember to extend.

use std::collections::{BTreeMap, BTreeSet};

use chalk_formal::{Spec, Value};

use super::{production, sql_literals};

const SQLITE: &str = include_str!("../sqlite.rs");
const POSTGRES: &str = include_str!("../postgres.rs");

/// `(table, column) -> ON DELETE action` for every foreign key the given
/// dialect's migrations leave in place, applied in file order so a later
/// migration that re-adds a constraint wins.
fn foreign_keys(dialect: &str) -> BTreeMap<(String, String), String> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../migrations")
        .join(dialect);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "sql"))
        .collect();
    files.sort();

    let mut out = BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        let code: String = text
            .lines()
            .map(|l| l.split("--").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
            .to_uppercase();
        for stmt in code.split(';') {
            let Some(table) = statement_table(stmt) else {
                continue;
            };
            for (i, _) in stmt.match_indices("REFERENCES") {
                let column = fk_column(&stmt[..i]);
                let rest = &stmt[i..];
                let tail = rest[rest.find(')').map_or(rest.len(), |c| c + 1)..]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let action = [
                    ("ON DELETE CASCADE", "cascade"),
                    ("ON DELETE SET NULL", "set_null"),
                    ("ON DELETE RESTRICT", "restrict"),
                    ("ON DELETE NO ACTION", "no_action"),
                ]
                .iter()
                .find(|(sql, _)| tail.starts_with(sql))
                .map_or("no_action", |(_, name)| name);
                out.insert((table.clone(), column), action.to_string());
            }
        }
    }
    out
}

fn statement_table(stmt: &str) -> Option<String> {
    let after = ["CREATE TABLE IF NOT EXISTS ", "ALTER TABLE "]
        .iter()
        .find_map(|kw| stmt.find(kw).map(|i| &stmt[i + kw.len()..]))?;
    after
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .find(|w| !w.is_empty())
        .map(str::to_lowercase)
}

/// The column a `REFERENCES` clause belongs to, from the text before it.
fn fk_column(before: &str) -> String {
    if let Some(fk) = before.rfind("FOREIGN KEY") {
        if !before[fk..].contains(',') {
            let inner = &before[fk..];
            let open = inner.find('(').expect("FOREIGN KEY (col)");
            let close = inner.find(')').expect("FOREIGN KEY (col)");
            return inner[open + 1..close].trim().to_lowercase();
        }
    }
    let mut seg = before
        .rfind([',', '('])
        .map_or(before, |p| &before[p + 1..]);
    if let Some(p) = seg.rfind("ADD COLUMN") {
        seg = &seg[p + "ADD COLUMN".len()..];
    }
    seg.split_whitespace()
        .find(|w| !matches!(*w, "IF" | "NOT" | "EXISTS"))
        .expect("a column name before REFERENCES")
        .to_lowercase()
}

/// `(table, compared against datetime('now'))` for every timestamp
/// comparison in the SQLite driver's statements that name their table.
fn sqlite_time_comparisons() -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for lit in sql_literals(production(SQLITE)) {
        let Some(table) = ["FROM ", "UPDATE ", "INTO "]
            .iter()
            .filter_map(|kw| lit.find(kw).map(|i| (i, &lit[i + kw.len()..])))
            .min_by_key(|(i, _)| *i)
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .map(|t| t.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_')))
        else {
            continue;
        };
        let words: Vec<&str> = lit.split_whitespace().collect();
        for w in words.windows(3) {
            let column = w[0].trim_start_matches('(');
            let is_time = column.ends_with("_at") || column == "run_after";
            if is_time && matches!(w[1], "<" | ">" | "<=" | ">=") {
                out.push((table.to_string(), w[2].starts_with("datetime('now')")));
            }
        }
    }
    out
}

#[test]
fn conforms_to_tla_driver_parity() {
    let spec = Spec::load("DriverParity");

    // 1. Upserts. SQLite's REPLACE deletes and re-inserts; anything else in
    //    either driver updates in place.
    let strategy = |src: &str| {
        let replaces = sql_literals(production(src)).iter().any(|sql| {
            let sql = sql.to_uppercase();
            sql.starts_with("INSERT OR REPLACE") || sql.starts_with("REPLACE INTO")
        });
        Value::from(if replaces {
            "delete_then_insert"
        } else {
            "update_in_place"
        })
    };
    let upserts = spec.mapping("UpsertStrategy");
    assert_eq!(upserts["sqlite"], strategy(SQLITE), "sqlite upserts");
    assert_eq!(upserts["postgres"], strategy(POSTGRES), "postgres upserts");

    // 2. ON DELETE actions: the set the migrations use, identical per FK in
    //    both dialects.
    let sqlite_fks = foreign_keys("sqlite");
    let postgres_fks = foreign_keys("postgres");
    assert!(
        sqlite_fks.len() > 40,
        "the FK scan found too little to trust"
    );
    assert_eq!(
        sqlite_fks, postgres_fks,
        "a foreign key's ON DELETE action differs between the dialects"
    );
    let actions: BTreeSet<&str> = sqlite_fks.values().map(String::as_str).collect();
    spec.assert_strings("OnDeleteActions", actions);

    // 3. Time comparisons: which tables are compared against datetime('now'),
    //    and that every compared table has a declared storage format.
    let comparisons = sqlite_time_comparisons();
    let against_now: BTreeSet<&str> = comparisons
        .iter()
        .filter(|(_, now)| *now)
        .map(|(t, _)| t.as_str())
        .collect();
    spec.assert_strings("ComparedAgainstNow", against_now);
    let declared: BTreeSet<String> = spec.mapping("SqliteTimeText").into_keys().collect();
    for (table, _) in &comparisons {
        assert!(
            declared.contains(table),
            "sqlite.rs compares a timestamp of `{table}`, which DriverParity.tla's \
             SqliteTimeText does not declare a storage format for"
        );
    }
}

#[test]
fn the_fk_scanner_reads_every_clause_form() {
    assert_eq!(
        fk_column("CREATE TABLE T (\n ID TEXT, USER_ID TEXT NOT NULL "),
        "user_id"
    );
    assert_eq!(
        fk_column("ALTER TABLE T ADD COLUMN IF NOT EXISTS SET_ID TEXT "),
        "set_id"
    );
    assert_eq!(
        fk_column("ALTER TABLE T ADD CONSTRAINT C FOREIGN KEY (EP_ID)\n "),
        "ep_id"
    );
    assert_eq!(
        statement_table("\nCREATE TABLE IF NOT EXISTS ITEMS (").as_deref(),
        Some("items")
    );
}
