"""Unit tests for scripts/architecture-lint.sh.

Run: python3 -m unittest discover scripts/architecture-lint-tests

The lint's Python lives inline in the bash script (house style); load_lint()
executes that heredoc as a module, so these tests exercise exactly the code
CI runs. Fixture workspaces are written to a temp dir per test and read with
the real `cargo metadata`, as the lint does on the repo.
"""
import copy
import json
import os
import shutil
import tempfile
import textwrap
import types
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO, "scripts", "architecture-lint.sh")
SCHEMA = os.path.join(REPO, "architecture.schema.json")
MARKER = "<<'PYEOF'\n"


def load_lint():
    with open(SCRIPT, encoding="utf-8") as fh:
        text = fh.read()
    start = text.index(MARKER) + len(MARKER)
    end = text.rindex("\nPYEOF")
    # Pad with newlines so tracebacks point at the right line of the .sh.
    body = "\n" * text.count("\n", 0, start) + text[start:end]
    mod = types.ModuleType("architecture_lint")
    mod.__file__ = SCRIPT
    exec(compile(body, SCRIPT, "exec"), mod.__dict__)
    return mod


lint = load_lint()
HAVE_CARGO = shutil.which("cargo") is not None


def scan_src(src, scope=()):
    return lint.scan(lint.lex(textwrap.dedent(src)), scope)


def ref_paths(src, scope=()):
    return ["::".join(segs) for _, _, segs, _ in scan_src(src, scope).refs]


# ---------------------------------------------------------------------------
# A small fixture workspace: an app, a domain crate with tiered modules, an
# empty interface crate, and a dev-only test kit.
# ---------------------------------------------------------------------------

BASE_CRATES = {
    "fx-app": {
        "dir": "crates/app",
        "deps": ["fx-core"],
        "files": {
            "main.rs": "mod cmd;\nfn main() { cmd::run(); }\n",
            "cmd.rs": "pub fn run() { fx_core::db::open(); }\n",
        },
    },
    "fx-core": {
        "dir": "crates/core",
        "dev": ["fx-testkit"],
        "files": {
            "lib.rs": "pub mod db;\npub mod error;\npub mod models;\npub mod webhooks;\n",
            "error.rs": "pub struct Error;\n",
            "models/mod.rs": "use crate::error::Error;\npub struct User;\n",
            "db/mod.rs": "use crate::models::User;\nuse crate::error::Error;\npub fn open() {}\npub struct Repo;\n",
            "webhooks/mod.rs": "pub mod delivery;\npub mod models;\n",
            "webhooks/models.rs": "use crate::models::User;\npub struct Hook;\n",
            "webhooks/delivery.rs": "use super::models::Hook;\nuse crate::db::Repo;\n",
            "webhooks/tests.rs": "use crate::nowhere::Ignored;\n",
        },
    },
    "fx-web": {"dir": "crates/web", "files": {"lib.rs": "pub fn page() {}\n"}},
    "fx-testkit": {"dir": "crates/testkit", "files": {"lib.rs": "pub fn fixture() {}\n"}},
}

BASE_ARCH = {
    "$schema": "./architecture.schema.json",
    "version": 1,
    "projects": {
        "fx-app": {
            "root": "crates/app", "description": "app", "tags": ["layer:app"],
            "modules": {"crate": {"tags": ["tier:root"]}, "cmd": {"tags": ["tier:feature"]}},
        },
        "fx-core": {
            "root": "crates/core", "description": "domain", "tags": ["layer:domain"],
            "modules": {
                "crate": {"tags": ["tier:root"]},
                "error": {"tags": ["tier:foundation"]},
                "models": {"tags": ["tier:types"]},
                "db": {"tags": ["tier:persistence"]},
                "webhooks": {"tags": ["tier:service"]},
                "webhooks::models": {"tags": ["tier:types"]},
            },
            "moduleConstraints": [
                {"sourceTag": "tier:foundation", "onlyDependOnModulesWithTags": ["tier:foundation"]},
                {"sourceTag": "tier:types", "onlyDependOnModulesWithTags": ["tier:foundation", "tier:types"],
                 "bannedExternalImports": ["sqlx"]},
                {"sourceTag": "tier:persistence",
                 "onlyDependOnModulesWithTags": ["tier:foundation", "tier:types", "tier:persistence"]},
                {"sourceTag": "tier:service", "onlyDependOnModulesWithTags": ["tier:*"]},
            ],
        },
        "fx-web": {
            "root": "crates/web", "description": "ui", "tags": ["layer:interface"],
            "modules": {"crate": {"tags": ["tier:root"]}},
        },
        "fx-testkit": {
            "root": "crates/testkit", "description": "tests", "tags": ["layer:foundation"],
            "devDependencyOnly": True, "modules": {"crate": {"tags": ["tier:root"]}},
        },
    },
    "depConstraints": [
        {"sourceTag": "layer:app", "onlyDependOnLibsWithTags": ["layer:interface", "layer:domain", "layer:foundation"]},
        {"sourceTag": "layer:domain", "onlyDependOnLibsWithTags": ["layer:foundation"],
         "bannedExternalImports": ["axum", "askama*"]},
        {"sourceTag": "layer:foundation", "notDependOnLibsWithTags": ["*"]},
    ],
    "moduleConstraints": [{"sourceTag": "*", "notDependOnModulesWithTags": ["tier:root"]}],
    "exceptions": [],
}


def write_workspace(root, crates, arch):
    dirs = [c["dir"] for c in crates.values()]
    with open(os.path.join(root, "Cargo.toml"), "w") as fh:
        fh.write('[workspace]\nresolver = "2"\nmembers = [%s]\n' % ", ".join(f'"{d}"' for d in dirs))
    by_name = {n: c["dir"] for n, c in crates.items()}
    for name, c in crates.items():
        cdir = os.path.join(root, c["dir"])
        os.makedirs(os.path.join(cdir, "src"), exist_ok=True)

        def deps(names):
            out = []
            for d in names:
                if d in by_name:
                    rel = os.path.relpath(os.path.join(root, by_name[d]), cdir)
                    out.append(f'{d} = {{ path = "{rel}" }}')
                else:
                    out.append(f'{d} = "1"')
            return "\n".join(out)

        toml = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
        toml += "\n[dependencies]\n" + deps(c.get("deps", []) + c.get("ext", [])) + "\n"
        toml += "\n[dev-dependencies]\n" + deps(c.get("dev", [])) + "\n"
        with open(os.path.join(cdir, "Cargo.toml"), "w") as fh:
            fh.write(toml)
        for rel, body in c["files"].items():
            path = os.path.join(cdir, "src", rel) if not rel.startswith("/") else os.path.join(cdir, rel[1:])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(body)
    with open(os.path.join(root, "architecture.json"), "w") as fh:
        json.dump(arch, fh, indent=2)
    shutil.copy(SCHEMA, os.path.join(root, "architecture.schema.json"))


@unittest.skipUnless(HAVE_CARGO, "cargo is needed to read fixture workspaces")
class FixtureCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.crates = copy.deepcopy(BASE_CRATES)
        self.arch = copy.deepcopy(BASE_ARCH)

    def tearDown(self):
        self._tmp.cleanup()

    def lint(self):
        write_workspace(self.root, self.crates, self.arch)
        return lint.run(self.root)

    def core(self):
        return self.crates["fx-core"]["files"]

    def core_modules(self):
        return self.arch["projects"]["fx-core"]["modules"]

    def assertClean(self, res):
        self.assertEqual(res.errors, [], "\n".join(res.errors))

    def assertError(self, res, *needles):
        hits = [e for e in res.errors if all(n in e for n in needles)]
        self.assertTrue(hits, f"no error containing {needles!r} in:\n" + "\n".join(res.errors))
        return hits[0]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


class UseTreeTests(unittest.TestCase):
    def test_grouped_and_nested_groups_expand(self):
        self.assertEqual(
            lint.expand_use("use crate::{models::X, db::{Y, Z}};"),
            [("crate::models::X", "X"), ("crate::db::Y", "Y"), ("crate::db::Z", "Z")],
        )

    def test_self_names_the_prefix(self):
        self.assertEqual(
            lint.expand_use("use crate::models::{self, user::{self as u, User}};"),
            [("crate::models", "models"), ("crate::models::user", "u"), ("crate::models::user::User", "User")],
        )

    def test_aliases_globs_and_underscore(self):
        self.assertEqual(
            lint.expand_use("use crate::db::Repo as R; use super::*; use crate::x::Trait as _;"),
            [("crate::db::Repo", "R"), ("super::*", None), ("crate::x::Trait", None)],
        )

    def test_multiline_tree_with_comments_and_trailing_commas(self):
        src = """
        use crate::{
            // models::Commented,
            a::{b, /* c::Hidden, */ d,},
            e,
        };
        """
        self.assertEqual(lint.expand_use(src), [("crate::a::b", "b"), ("crate::a::d", "d"), ("crate::e", "e")])

    def test_macro_use_keeps_the_known_prefix(self):
        self.assertEqual(lint.expand_use("macro_rules! m { ($n:ident) => { use $crate::models::$n; }; }"),
                         [("crate::models", None)])

    def test_attribute_paths_are_references(self):
        self.assertEqual(ref_paths('#[derive(Debug, sqlx::FromRow)]\n#[serde(with = "crate::db::Str")]\nstruct S;'),
                         ["sqlx::FromRow"])

    def test_pub_use_and_visibility_are_not_paths(self):
        src = "pub(crate) use crate::db::Repo;\npub(in crate::models) fn f() {}\npub(super) struct S;\n"
        self.assertEqual(ref_paths(src), ["crate::db::Repo"])


class StrippingTests(unittest.TestCase):
    def test_comments_doc_links_and_strings_are_not_references(self):
        src = r'''
        //! Module docs mention [`crate::db::Docs`].
        /// See [`crate::db::Link`] and crate::db::Prose.
        /* block crate::db::Block /* nested crate::db::Nested */ still comment crate::db::Still */
        fn f() -> &'static str {
            let _c = '{';
            let _q = '\''; let _bs = '\\'; let _u = '\u{7D}';
            let _s = "crate::db::InString \" escaped crate::db::Escaped";
            let _r = r#"crate::db::Raw "quoted" "#;
            let _b = b"crate::db::Bytes";
            crate::models::real();
            "crate::db::Last"
        }
        '''
        self.assertEqual(ref_paths(src), ["crate::models::real"])

    def test_line_numbers_survive_stripping(self):
        src = '/* one\ntwo */\nlet s = "a\nb";\nuse crate::db::X;\n'
        fs = lint.scan(lint.lex(src), ())
        self.assertEqual([(line, "::".join(s)) for line, _, s, _ in fs.refs], [(5, "crate::db::X")])

    def test_dollar_crate_in_macros_counts(self):
        self.assertEqual(ref_paths("macro_rules! m { () => { $crate::error::Error }; }"),
                         ["crate::error::Error"])


class CfgTestTests(unittest.TestCase):
    def test_cfg_test_items_are_skipped(self):
        src = """
        use crate::db::Kept;
        #[cfg(test)]
        mod tests {
            use crate::db::Hidden;
            fn f() { let _ = '}'; crate::db::AlsoHidden::new(); }
        }
        #[cfg(test)]
        #[allow(dead_code)]
        pub(crate) fn helper() -> Result<(), ()> { crate::db::Helper::x() }
        #[cfg(test)]
        use crate::db::{A, B};
        #[cfg(all(test, feature = "x"))]
        const X: u8 = crate::db::ALL;
        #[cfg(not(test))]
        fn prod() { crate::db::NotTest::run(); }
        fn after() { crate::models::After::run(); }
        """
        self.assertEqual(ref_paths(src), ["crate::db::Kept", "crate::db::NotTest::run", "crate::models::After::run"])

    def test_a_string_saying_test_is_not_cfg_test(self):
        src = """
        #[cfg(all(feature = "test", unix))]
        fn kept() { crate::db::Kept::run(); }
        #[cfg(any(test, feature = "x"))]
        fn also_kept() { crate::db::AlsoKept::run(); }
        """
        self.assertEqual(ref_paths(src), ["crate::db::Kept::run", "crate::db::AlsoKept::run"])

    def test_cfg_test_mod_declaration_is_recorded(self):
        fs = scan_src("#[cfg(test)]\n#[path = \"x.rs\"]\nmod helpers;\npub mod real;\n", ("db",))
        self.assertEqual(fs.test_mods, [("db", "helpers")])

    def test_inner_cfg_test_marks_the_file(self):
        self.assertTrue(scan_src("#![cfg(test)]\nuse crate::db::X;\n").file_is_test)

    def test_inline_modules_extend_the_scope(self):
        fs = scan_src("mod inner {\n    use super::sibling::X;\n}\nuse super::Y;\n", ("webhooks", "delivery"))
        self.assertEqual([(scope, "::".join(s)) for _, scope, s, _ in fs.refs], [
            (("webhooks", "delivery", "inner"), "super::sibling::X"),
            (("webhooks", "delivery"), "super::Y"),
        ])


class ResolutionTests(unittest.TestCase):
    def test_most_specific_declared_key_wins(self):
        keys = {"crate", "webhooks", "webhooks::models"}
        self.assertEqual(lint.resolve_key(("webhooks", "models", "inner"), keys), "webhooks::models")
        self.assertEqual(lint.resolve_key(("webhooks", "delivery"), keys), "webhooks")
        self.assertEqual(lint.resolve_key((), keys), "crate")
        self.assertIsNone(lint.resolve_key(("undeclared",), keys))

    def test_file_module_paths(self):
        self.assertEqual(lint.file_module_path("lib.rs"), ())
        self.assertEqual(lint.file_module_path("db/mod.rs"), ("db",))
        self.assertEqual(lint.file_module_path("webhooks/delivery.rs"), ("webhooks", "delivery"))
        self.assertTrue(lint.is_test_path("db/tests/parity.rs"))
        self.assertTrue(lint.is_test_path("asset_csv/tests.rs"))
        self.assertFalse(lint.is_test_path("tests_support.rs"))


class SchemaTests(unittest.TestCase):
    def setUp(self):
        with open(SCHEMA, encoding="utf-8") as fh:
            self.schema = json.load(fh)

    def test_repo_manifest_is_valid(self):
        arch = lint.load_json_strict(os.path.join(REPO, "architecture.json"))
        self.assertEqual(lint.validate_schema(arch, self.schema), [])

    def test_fixture_manifest_is_valid(self):
        self.assertEqual(lint.validate_schema(BASE_ARCH, self.schema), [])

    def test_missing_tags_and_bad_shapes_are_reported(self):
        arch = copy.deepcopy(BASE_ARCH)
        del arch["projects"]["fx-core"]["modules"]["db"]["tags"]
        arch["projects"]["fx-web"]["tags"] = []
        arch["exceptions"] = [{"from": "fx-core::db", "to": "fx-core::models", "reason": "short"}]
        errs = "\n".join(lint.validate_schema(arch, self.schema))
        self.assertIn("missing required property 'tags'", errs)
        self.assertIn("needs at least 1 item", errs)
        self.assertIn("at least 20 characters", errs)

    def test_const_is_type_strict(self):
        arch = copy.deepcopy(BASE_ARCH)
        arch["version"] = True  # Python says True == 1; JSON Schema does not
        self.assertIn("must be 1", "\n".join(lint.validate_schema(arch, self.schema)))

    def test_unsupported_schema_keyword_is_loud(self):
        self.assertIn("unsupported keyword", lint.validate_schema({}, {"if": {}})[0])

    def test_duplicate_keys_are_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write('{"a": 1, "a": 2}')
        try:
            with self.assertRaisesRegex(ValueError, "duplicate key 'a'"):
                lint.load_json_strict(fh.name)
        finally:
            os.unlink(fh.name)


class TarjanTests(unittest.TestCase):
    def test_components(self):
        comps = lint.tarjan({"a", "b", "c", "d"}, [("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")])
        self.assertIn(["a", "b", "c"], comps)
        self.assertIn(["d"], comps)


# ---------------------------------------------------------------------------
# Whole-workspace behaviour
# ---------------------------------------------------------------------------


class WorkspaceTests(FixtureCase):
    def test_base_fixture_is_clean(self):
        res = self.lint()
        self.assertClean(res)
        self.assertEqual(res.crates, 4)
        graph = res.graph["fx-core"]
        # super::models inside webhooks/delivery.rs is crate::webhooks::models
        self.assertIn(("webhooks", "webhooks::models"), graph)
        self.assertIn(("webhooks", "db"), graph)
        self.assertIn(("webhooks::models", "models"), graph)
        # webhooks/tests.rs is test code and never scanned
        self.assertFalse(any("tests.rs" in loc for locs in graph.values() for loc in locs))

    def test_undeclared_module_fails(self):
        self.core()["lib.rs"] += "pub mod jobs;\n"
        self.core()["jobs.rs"] = "pub fn run() {}\n"
        self.assertError(self.lint(), "fx-core", "module 'jobs'", "crates/core/src/jobs.rs", "not declared")

    def test_test_only_modules_need_no_declaration(self):
        self.core()["lib.rs"] += "#[cfg(test)]\nmod test_support;\n"
        self.core()["test_support.rs"] = "use crate::db::Repo;\n"
        self.core()["/tests/integration.rs"] = "fn t() {}\n"
        self.assertClean(self.lint())

    def test_stale_module_declaration_fails(self):
        self.core_modules()["ghost"] = {"tags": ["tier:service"]}
        self.core_modules()["webhooks::gone"] = {"tags": ["tier:service"]}
        res = self.lint()
        self.assertError(res, "module 'ghost' is declared", "no such")
        self.assertError(res, "module 'webhooks::gone' is declared")

    def test_undeclared_and_vanished_crates_fail(self):
        del self.arch["projects"]["fx-web"]
        self.arch["projects"]["fx-old"] = copy.deepcopy(BASE_ARCH["projects"]["fx-web"])
        self.arch["projects"]["fx-old"]["root"] = "crates/old"
        res = self.lint()
        self.assertError(res, "crate fx-web (crates/web) is a workspace member but is not declared")
        self.assertError(res, "project fx-old is declared", "not a workspace member")

    def test_root_mismatch_fails(self):
        self.arch["projects"]["fx-web"]["root"] = "crates/website"
        self.assertError(self.lint(), "project fx-web: root is 'crates/website'", "'crates/web'")

    def test_forbidden_module_edge_names_file_line_tags_and_rule(self):
        self.core()["models/mod.rs"] += "fn f() {\n    crate::db::open();\n}\n"
        e = self.assertError(self.lint(), "module edge models -> db is not allowed")
        self.assertIn("models [tier:types] -> db [tier:persistence]", e)
        self.assertIn("tier:types may only depend on modules tagged tier:foundation, tier:types", e)
        self.assertIn("crates/core/src/models/mod.rs:4  crate::db::open", e)

    def test_grouped_use_and_super_super_edges_are_found(self):
        self.core()["webhooks/models.rs"] = "use crate::{error::Error, models::{User, self}};\n"
        self.core()["webhooks/delivery.rs"] = "use super::super::db::Repo;\nuse super::models::Hook;\n"
        res = self.lint()
        self.assertClean(res)
        g = res.graph["fx-core"]
        self.assertIn(("webhooks::models", "error"), g)
        self.assertIn(("webhooks", "db"), g)
        self.assertIn(("webhooks", "webhooks::models"), g)

    def test_doc_links_do_not_create_edges(self):
        self.core()["models/mod.rs"] += "/// Persisted by [`crate::db::Repo`].\npub struct Doc;\n"
        self.assertClean(self.lint())

    def test_reexports_resolve_to_the_defining_module(self):
        self.core()["lib.rs"] += "pub use models::User;\n"
        self.core()["webhooks/models.rs"] = "use crate::User;\n"
        res = self.lint()
        self.assertClean(res)  # no edge to the crate root
        self.assertIn(("webhooks::models", "models"), res.graph["fx-core"])
        self.assertIn(("crate", "models"), res.graph["fx-core"])

    def test_edge_to_crate_root_is_forbidden_by_global_rule(self):
        self.core()["lib.rs"] += "pub struct AppState;\n"
        self.core()["db/mod.rs"] += "use crate::AppState;\n"
        self.assertError(self.lint(), "module edge db -> crate", "must not depend on modules tagged tier:root")

    def test_templates_count_for_the_module_that_names_them(self):
        self.core()["webhooks/models.rs"] += '#[derive(Template)]\n#[template(path = "hook.html")]\nstruct T;\n'
        self.core()["/templates/base.html"] = "<p>{{ crate::db::open() }}</p>\n"
        self.core()["/templates/hook.html"] = '{%- extends "base.html" -%}\n{# crate::db::Commented #}\n'
        e = self.assertError(self.lint(), "module edge webhooks::models -> db")
        self.assertIn("crates/core/templates/base.html:1", e)

    def test_unreadable_template_is_loud(self):
        self.core()["webhooks/models.rs"] += '#[template(path = "missing.html")]\nstruct T;\n'
        self.assertError(self.lint(), "names template 'missing.html'", "cannot read")

    def test_forbidden_crate_edge_fails(self):
        self.crates["fx-core"]["deps"] = ["fx-web"]
        e = self.assertError(self.lint(), "crate edge fx-core -> fx-web (normal dependency")
        self.assertIn("layer:domain may only depend on crates tagged layer:foundation", e)

    def test_dev_dependency_edges_are_checked_too(self):
        self.crates["fx-core"]["dev"] = ["fx-testkit", "fx-web"]
        self.assertError(self.lint(), "crate edge fx-core -> fx-web (dev dependency")

    def test_kinds_scope_a_dep_constraint_to_dependency_kinds(self):
        # A domain crate may test against the interface crate, but never link it.
        rules = self.arch["depConstraints"]
        rules[1]["kinds"] = ["normal", "build"]
        rules.insert(2, {"sourceTag": "layer:domain", "kinds": ["dev"],
                         "onlyDependOnLibsWithTags": ["layer:interface", "layer:foundation"]})
        self.crates["fx-core"]["dev"] = ["fx-testkit", "fx-web"]
        self.assertClean(self.lint())
        self.crates["fx-core"]["deps"] = ["fx-web"]
        e = self.assertError(self.lint(), "crate edge fx-core -> fx-web (normal dependency")
        self.assertIn("layer:domain (normal/build dependencies) may only depend on crates tagged layer:foundation", e)
        # The normal/build rule still carries its external bans.
        self.crates["fx-core"]["deps"] = []
        self.crates["fx-core"]["ext"] = ["axum"]
        self.assertError(self.lint(), "crate fx-core", "dependency on axum", "banned for layer:domain")

    def test_unknown_dependency_kind_is_a_schema_error(self):
        self.arch["depConstraints"][1]["kinds"] = ["runtime"]
        self.assertError(self.lint(), "depConstraints[1].kinds[0]", "must be one of")

    def test_dev_dependency_only_violation_fails(self):
        self.crates["fx-app"]["deps"] = ["fx-core", "fx-testkit"]
        self.assertError(self.lint(), "fx-app -> fx-testkit", "devDependencyOnly")

    def test_banned_external_fails_for_normal_deps_only(self):
        self.crates["fx-core"]["dev"] = ["fx-testkit", "askama"]
        self.assertClean(self.lint())
        self.crates["fx-core"]["ext"] = ["axum"]
        e = self.assertError(self.lint(), "crate fx-core", "dependency on axum", "banned for layer:domain")
        self.assertIn("crates/core/Cargo.toml:", e)

    def test_module_level_banned_external_fails(self):
        self.crates["fx-core"]["ext"] = ["sqlx"]
        self.core()["db/mod.rs"] += "use sqlx::Pool;\n"
        self.assertClean(self.lint())
        self.core()["models/mod.rs"] += "#[derive(sqlx::FromRow)]\npub struct Row;\n"
        self.assertError(self.lint(), "module models [tier:types] uses crate sqlx", "models/mod.rs:3")

    def test_module_of_a_sibling_crate_can_be_banned(self):
        self.crates["fx-core"]["deps"] = ["fx-testkit"]
        self.arch["projects"]["fx-testkit"].pop("devDependencyOnly")
        self.crates["fx-testkit"]["files"]["lib.rs"] = "pub mod ports;\npub mod types;\n"
        self.crates["fx-testkit"]["files"]["ports.rs"] = "pub trait Repo {}\n"
        self.crates["fx-testkit"]["files"]["types.rs"] = "pub struct Row;\n"
        self.arch["projects"]["fx-testkit"]["modules"].update(
            {"ports": {"tags": ["tier:ports"]}, "types": {"tags": ["tier:types"]}})
        rule = self.arch["projects"]["fx-core"]["moduleConstraints"][1]  # tier:types
        rule["bannedExternalImports"] = ["sqlx", "fx-testkit::ports"]
        self.core()["models/mod.rs"] += "use fx_testkit::types::Row;\n"
        self.assertClean(self.lint())
        self.core()["models/mod.rs"] += "use fx_testkit::{ports::Repo};\n"
        self.assertError(self.lint(), "module models [tier:types] uses crate fx-testkit::ports", "models/mod.rs:4")

    def setup_cycle(self):
        self.core()["lib.rs"] += "pub mod jobs;\n"
        self.core()["jobs.rs"] = "use crate::webhooks::delivery::send;\npub fn tick() {}\n"
        self.core()["webhooks/delivery.rs"] += "pub fn send() { crate::jobs::tick(); }\n"
        self.core_modules()["jobs"] = {"tags": ["tier:service"]}

    def test_cycle_fails(self):
        self.setup_cycle()
        e = self.assertError(self.lint(), "dependency cycle between modules jobs, webhooks")
        self.assertIn("jobs -> webhooks", e)
        self.assertIn("webhooks -> jobs", e)

    def test_excepted_cycle_edge_passes_and_is_used(self):
        self.setup_cycle()
        self.arch["exceptions"] = [{"from": "fx-core::jobs", "to": "fx-core::webhooks",
                                    "reason": "jobs reaches back into delivery until the queue moves"}]
        res = self.lint()
        self.assertClean(res)
        self.assertEqual((res.exception_entries, res.exception_edges), (1, 1))

    def test_excepted_violation_passes(self):
        self.core()["models/mod.rs"] += "use crate::db::Repo;\n"
        self.arch["exceptions"] = [{"from": "fx-core::models", "to": ["fx-core::db"],
                                    "reason": "models borrows Repo until the row mapping moves into db"}]
        self.assertClean(self.lint())

    def test_stale_exception_fails(self):
        self.arch["exceptions"] = [
            {"from": "fx-core::db", "to": "fx-core::models", "reason": "allowed edge, so the exception is stale"},
            {"from": ["fx-core::error", "fx-core::db"], "to": "fx-core::webhooks",
             "reason": "edges that do not exist at all are stale too"},
            {"from": "fx-app", "to": "fx-core", "reason": "an allowed crate edge is no exception"},
            {"from": "fx-core::models", "to": "extern:sqlx", "reason": "no such use, so this is stale"},
        ]
        res = self.lint()
        self.assertError(res, "exceptions[0]: fx-core::db -> fx-core::models is stale",
                         "no longer violates a constraint or closes a cycle")
        self.assertError(res, "exceptions[1]: fx-core::error -> fx-core::webhooks is stale", "no longer exists")
        self.assertError(res, "exceptions[1]: fx-core::db -> fx-core::webhooks is stale")
        self.assertError(res, "exceptions[2]: fx-app -> fx-core is stale")
        self.assertError(res, "exceptions[3]: fx-core::models -> extern:sqlx is stale")

    def test_exception_becomes_stale_once_the_cycle_is_broken(self):
        self.setup_cycle()
        self.arch["exceptions"] = [{"from": "fx-core::jobs", "to": "fx-core::webhooks",
                                    "reason": "jobs reaches back into delivery until the queue moves"}]
        self.core()["webhooks/delivery.rs"] = "use super::models::Hook;\npub fn send() {}\n"
        self.assertError(self.lint(), "fx-core::jobs -> fx-core::webhooks is stale")

    def test_malformed_exceptions_fail(self):
        self.arch["exceptions"] = [
            {"from": "fx-core::models", "to": "fx-web", "reason": "a module and a crate do not form an edge"},
            {"from": "fx-core::nope", "to": "fx-core::db", "reason": "the module is not declared anywhere"},
            {"from": "fx-core::db", "to": "fx-app::cmd", "reason": "modules of two different crates"},
        ]
        res = self.lint()
        self.assertError(res, "exceptions[0]", "two crates, or two modules of the same crate")
        self.assertError(res, "exceptions[1]", "names no declared module of fx-core")
        self.assertError(res, "exceptions[2]", "two crates, or two modules of the same crate")

    def test_schema_violation_stops_early(self):
        self.arch["projects"]["fx-web"]["tags"] = ["NotATag"]
        self.assertError(self.lint(), "does not match architecture.schema.json", "'NotATag'")


if __name__ == "__main__":
    unittest.main()
