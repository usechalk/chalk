#!/usr/bin/env bash
# architecture-lint: architecture.json is the Nx-style map of this workspace
# (project tags + depConstraints, module tags + moduleConstraints, and a
# ratcheting exceptions list); this script fails when the code disagrees.
#
# Nothing is hand-maintained here (AGENTS.md, "Derive the list from the thing
# itself"): every run re-derives
#   - the crates, from `cargo metadata --no-deps`, and fails on a crate that
#     architecture.json does not declare or a declared one that is gone;
#   - each crate's modules, from its src tree (test code excluded: tests.rs,
#     tests/ dirs, #[cfg(test)] modules), and fails on an undeclared module
#     or a stale declaration;
#   - the module graph, by parsing every `crate::`/`super::`/`self::` path
#     and use tree (comments, doc links and strings stripped, #[cfg(test)]
#     items skipped, askama templates attributed to the module that names
#     them), and fails on an edge a constraint forbids or a cycle.
# Exceptions must each still be needed: a fixed one fails as stale, so the
# list only shrinks.
#
# Usage:
#   scripts/architecture-lint.sh                  # lint the workspace
#   scripts/architecture-lint.sh --graph [crate]  # also print the derived module graph
#
# Tests: python3 -m unittest discover scripts/architecture-lint-tests
# (they load the Python below straight out of this file).
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - "$@" <<'PYEOF'
"""architecture-lint: enforce architecture.json against the code.

Everything is derived on each run: the crate list from `cargo metadata`, the
module list from each crate's src tree, the module graph from the Rust source
itself. architecture.json only states intent (tags, constraints, exceptions);
anything that exists in the code but not in the manifest, or the other way
round, is an error.
"""
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

# ---------------------------------------------------------------------------
# Lexer. Comments (doc comments included) vanish, and string/char literals
# become a single opaque `str` token, so neither a doc link [`crate::db::X`]
# nor "crate::x" inside a string can count as a reference. A literal's val
# starts with a quote character, so it can never compare equal to an ident or
# punctuation token. Line numbers are kept on every token for error messages.
# ---------------------------------------------------------------------------

IDENT_CHARS = re.compile(r"[A-Za-z0-9_\u0080-\U0010ffff]*")
NUMBER = re.compile(r"[0-9][0-9A-Za-z_]*")
RAW_STR = re.compile(r'(?:br|cr|r)(#*)"')


class Tok:
    __slots__ = ("kind", "val", "line")

    def __init__(self, kind, val, line):
        self.kind, self.val, self.line = kind, val, line

    def __repr__(self):
        return f"{self.kind}:{self.val!r}@{self.line}"


def _is_ident_start(c):
    return c == "_" or c.isalpha()


def lex(src):
    toks = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if src.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif src.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    line += src[i] == "\n"
                    i += 1
        elif c == '"' or (c in "bc" and src.startswith('"', i + 1)):
            start = line
            i += 1 if c == '"' else 2
            j = i
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 1
                i += 1
            toks.append(Tok("str", '"' + src[j:i], start))
            line += src.count("\n", j, i)
            i += 1
        elif c in "bcr" and RAW_STR.match(src, i):
            m = RAW_STR.match(src, i)
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            j = n if j < 0 else j
            toks.append(Tok("str", '"' + src[m.end() : j], line))
            line += src.count("\n", i, j)
            i = j + len(close)
        elif c == "b" and src.startswith("'", i + 1):
            i += 2
            while i < n and src[i] != "'":
                i += 2 if src[i] == "\\" else 1
            i += 1
            toks.append(Tok("str", "'", line))
        elif c == "'":
            # A char literal ('a', '\n', '{') or a lifetime / label ('a, 'static).
            if src.startswith("\\", i + 1):
                i += 1
                while i < n and src[i] != "'":
                    i += 2 if src[i] == "\\" else 1  # '\'' and '\\' close on the right quote
                i += 1
                toks.append(Tok("str", "'", line))
            elif i + 2 < n and src[i + 2] == "'":
                toks.append(Tok("str", "'", line))
                i += 3
            else:
                i = IDENT_CHARS.match(src, i + 1).end()
                toks.append(Tok("lifetime", "'", line))
        elif c == "r" and src.startswith("#", i + 1) and i + 2 < n and _is_ident_start(src[i + 2]):
            m = IDENT_CHARS.match(src, i + 2)  # raw identifier r#type
            toks.append(Tok("ident", src[i + 2 : m.end()], line))
            i = m.end()
        elif _is_ident_start(c):
            m = IDENT_CHARS.match(src, i)
            toks.append(Tok("ident", src[i : m.end()], line))
            i = m.end()
        elif c == "$" and src.startswith("crate", i + 1) and not IDENT_CHARS.match(src, i + 6).group():
            toks.append(Tok("ident", "crate", line))  # $crate:: inside macro_rules!
            i += 6
        elif c.isdigit():
            i = NUMBER.match(src, i).end()
            toks.append(Tok("num", "", line))
        elif src.startswith("::", i):
            toks.append(Tok("punct", "::", line))
            i += 2
        else:
            toks.append(Tok("punct", c, line))
            i += 1
    return toks


# ---------------------------------------------------------------------------
# use-tree parser (a real one; grouped trees nest arbitrarily):
#   UseTree := (Path '::')? '*'
#            | (Path '::')? '{' (UseTree (',' UseTree)* ','?)? '}'
#            | Path ('as' (Ident | '_'))?
# ---------------------------------------------------------------------------


def parse_use_tree(toks, i, prefix, out):
    """Parse one UseTree at toks[i], appending (segments, binding, line) to
    `out`. `binding` is the name the import introduces (None for a glob or
    `as _`). Returns the index just past the tree."""
    segs = list(prefix)
    n = len(toks)
    if i < n and toks[i].val == "::" and not segs:
        segs.append("::")  # `use ::foo` - an extern crate, never this crate
        i += 1
    while i < n:
        t = toks[i]
        if t.kind == "ident":
            segs.append(t.val)
            line = t.line
            i += 1
            if i < n and toks[i].val == "::":
                i += 1
                continue
            binding = segs[-1]
            if segs[-1] == "self":  # `{self, ..}` names the prefix itself
                segs.pop()
                binding = segs[-1] if segs else None
            if i + 1 < n and toks[i].kind == "ident" and toks[i].val == "as":
                binding = None if toks[i + 1].val == "_" else toks[i + 1].val
                i += 2
            if segs:
                out.append((segs, binding, line))
            return i
        if t.val == "*":
            out.append((segs + ["*"], None, t.line))
            return i + 1
        if t.val == "{":
            i += 1
            while i < n and toks[i].val != "}":
                if toks[i].val == ",":
                    i += 1
                    continue
                before = i
                i = parse_use_tree(toks, i, segs, out)
                if i == before:
                    i += 1  # malformed input: make progress rather than spin
            return i + 1
        break  # e.g. `use $crate::a::$name;` in a macro: keep the known prefix
    if len(segs) > len(prefix):
        out.append((segs, None, toks[min(i, n - 1)].line))
    return i


def expand_use(text):
    """Expand every `use` in `text` to ("a::b::c", binding) pairs."""
    toks = lex(text)
    out = []
    for i, t in enumerate(toks):
        if t.kind == "ident" and t.val == "use":
            parse_use_tree(toks, i + 1, [], out)
    return [("::".join(s), b) for s, b, _ in out]


# ---------------------------------------------------------------------------
# File scanner: tracks inline `mod x { }` scopes, skips #[cfg(test)] items by
# brace matching, and records every path that could name something in this
# crate. Resolution happens later, once the whole crate's modules are known.
# ---------------------------------------------------------------------------

OPENERS = "([{"
CLOSERS = ")]}"


def match_close(toks, i):
    """toks[i] is an opening bracket; return the index of its partner."""
    depth = 0
    for j in range(i, len(toks)):
        if toks[j].kind != "punct":
            continue
        if toks[j].val in OPENERS:
            depth += 1
        elif toks[j].val in CLOSERS:
            depth -= 1
            if depth == 0:
                return j
    return len(toks) - 1


def is_test_cfg(attr):
    """attr: the tokens inside #[...]. True for cfg(test) and for
    cfg(all(.., test, ..)); cfg(any(test, ..)) and cfg(not(test)) are not
    test-only and stay in."""
    vals = [t.val for t in attr]
    if vals == ["cfg", "(", "test", ")"]:
        return True
    if vals[:4] == ["cfg", "(", "all", "("]:
        depth = 0
        for v in vals[3:]:
            depth += v == "("
            depth -= v == ")"
            if depth == 1 and v == "test":
                return True
    return False


def skip_attrs(toks, i):
    n = len(toks)
    while i + 1 < n and toks[i].val == "#":
        j = i + 1 + (toks[i + 1].val == "!")
        if j < n and toks[j].val == "[":
            i = match_close(toks, j) + 1
        else:
            break
    return i


def skip_visibility(toks, i):
    if i < len(toks) and toks[i].val == "pub":
        i += 1
        if i < len(toks) and toks[i].val == "(":
            i = match_close(toks, i) + 1
    return i


def skip_item(toks, i):
    """Skip the item that starts at toks[i] (its attributes already consumed
    or not): up to a `;` at depth 0, or through the first `{...}` block at
    depth 0. A `use` item's braces are a use tree, not a body."""
    n = len(toks)
    i = skip_attrs(toks, i)
    k = skip_visibility(toks, i)
    is_use = k < n and toks[k].val == "use"
    depth = 0
    while i < n:
        v = toks[i].val if toks[i].kind == "punct" else None
        if v in ("(", "["):
            depth += 1
        elif v in (")", "]"):
            depth -= 1
        elif v == "{":
            j = match_close(toks, i)
            if depth == 0 and not is_use:
                return j + 1
            i = j
        elif v == "}" and depth <= 0:
            return i  # end of the enclosing block (attribute on an expression)
        elif v == ";" and depth == 0:
            return i + 1
        i += 1
    return n


class FileScan:
    def __init__(self):
        self.refs = []  # (line, scope, segs, kind): kind 'use' | 'path' | 'template'
        self.imports = []  # (scope, binding, segs): module-level `use`
        self.inline_mods = []  # scopes of non-test inline `mod x { }`
        self.test_mods = []  # scopes of #[cfg(test)] modules (inline or file)
        self.templates = []  # (line, scope, template path) from #[template(path = "..")]
        self.file_is_test = False


def _template_path(attr):
    vals = [(t.kind, t.val) for t in attr]
    if len(vals) < 2 or vals[0] != ("ident", "template") or vals[1] != ("punct", "("):
        return None
    for k in range(2, len(vals) - 2):
        if vals[k] == ("ident", "path") and vals[k + 1] == ("punct", "=") and vals[k + 2][0] == "str":
            return vals[k + 2][1][1:]
    return None


def scan(toks, base_scope):
    fs = FileScan()
    n = len(toks)
    stack = [(0, tuple(base_scope))]  # (brace depth the scope's items live at, scope)
    depth = 0
    i = 0
    while i < n:
        t = toks[i]
        v = t.val
        scope = stack[-1][1]
        if t.kind == "punct":
            if v == "#" and i + 1 < n:
                inner = toks[i + 1].val == "!"
                j = i + 1 + inner
                if j < n and toks[j].val == "[":
                    close = match_close(toks, j)
                    attr = toks[j + 1 : close]
                    if is_test_cfg(attr):
                        if inner and len(stack) == 1 and depth == 0:
                            fs.file_is_test = True  # #![cfg(test)] on the file
                            return fs
                        if inner:  # #![cfg(test)] inside an inline module
                            fs.test_mods.append(scope)
                            k, lvl = close + 1, 0
                            while k < n and not (toks[k].val == "}" and lvl == 0):
                                lvl += toks[k].val == "{"
                                lvl -= toks[k].val == "}"
                                k += 1
                            i = k
                            continue
                        k = skip_visibility(toks, skip_attrs(toks, close + 1))
                        if k + 1 < n and toks[k].val == "mod" and toks[k + 1].kind == "ident":
                            fs.test_mods.append(scope + (toks[k + 1].val,))
                        i = skip_item(toks, close + 1)
                        continue
                    tpl = _template_path(attr)
                    if tpl is not None:
                        fs.templates.append((t.line, scope, tpl))
                    i = j + 1  # scan inside: #[derive(sqlx::FromRow)] is a reference
                    continue
            elif v == "{":
                depth += 1
            elif v == "}":
                depth -= 1
                if len(stack) > 1 and depth < stack[-1][0]:
                    stack.pop()
            i += 1
            continue
        if t.kind != "ident":
            i += 1
            continue
        if v == "pub" and i + 1 < n and toks[i + 1].val == "(":
            i = match_close(toks, i + 1) + 1  # pub(crate), pub(in crate::x): not references
            continue
        if v == "mod" and i + 2 < n and toks[i + 1].kind == "ident" and toks[i + 2].val == "{":
            name = toks[i + 1].val
            fs.inline_mods.append(scope + (name,))
            depth += 1
            stack.append((depth, scope + (name,)))
            i += 3
            continue
        if v == "use":
            out = []
            j = parse_use_tree(toks, i + 1, [], out)
            module_level = depth == stack[-1][0]
            for segs, binding, line in out:
                fs.refs.append((line, scope, segs, "use"))
                if module_level and binding:
                    fs.imports.append((scope, binding, segs))
            i = j
            continue
        prev = toks[i - 1].val if i else ""
        if i + 2 < n and toks[i + 1].val == "::" and toks[i + 2].kind == "ident" and prev not in ("::", ".", "$"):
            segs = [v]
            j = i + 1
            while j + 1 < n and toks[j].val == "::" and toks[j + 1].kind == "ident":
                segs.append(toks[j + 1].val)
                j += 2
            fs.refs.append((t.line, scope, segs, "path"))
            i = j
            continue
        i += 1
    return fs


# Askama templates are compiled into the module that names them, so a
# `{{ crate::x::y() }}` inside one is a reference from that module.
TEMPLATE_CODE = re.compile(r"\{\{[-+~]?(.*?)[-+~]?\}\}|\{%[-+~]?(.*?)[-+~]?%\}", re.S)
TEMPLATE_COMMENT = re.compile(r"\{#.*?#\}", re.S)
TEMPLATE_LINK = re.compile(r'^\s*(?:extends|include|import)\s+"([^"]+)"')


def template_refs(template_dir, path, seen=None):
    """Return [(file, line, segs)] for every path in the template's code
    blocks, following extends/include/import transitively. Raises OSError
    when a template cannot be read, so a template dir the lint does not know
    about is a failure rather than a silent gap."""
    seen = set() if seen is None else seen
    if path in seen:
        return []
    seen.add(path)
    full = os.path.join(template_dir, path)
    with open(full, encoding="utf-8") as fh:
        text = TEMPLATE_COMMENT.sub(lambda m: "\n" * m.group(0).count("\n"), fh.read())
    out = []
    for m in TEMPLATE_CODE.finditer(text):
        code = m.group(1) if m.group(1) is not None else m.group(2)
        base_line = text.count("\n", 0, m.start()) + 1
        link = TEMPLATE_LINK.match(code)
        if link and m.group(2) is not None:
            out.extend(template_refs(template_dir, link.group(1), seen))
            continue
        toks = lex(code)
        for k, t in enumerate(toks):
            prev = toks[k - 1].val if k else ""
            if t.kind == "ident" and t.val in ("crate", "super", "self") and prev not in ("::", "."):
                segs = [t.val]
                j = k + 1
                while j + 1 < len(toks) and toks[j].val == "::" and toks[j + 1].kind == "ident":
                    segs.append(toks[j + 1].val)
                    j += 2
                if len(segs) > 1:
                    out.append((full, base_line + t.line - 1, segs))
    return out


# ---------------------------------------------------------------------------
# Crate model: modules derived from the src tree, test code excluded.
# ---------------------------------------------------------------------------

ROOT_FILES = ("lib.rs", "main.rs")


def file_module_path(rel):
    """rel: a path under src/ (posix). Module path tuple; () for crate roots."""
    parts = rel.split("/")
    if parts[0] == "bin" or (len(parts) == 1 and parts[0] in ROOT_FILES):
        return ()
    stem = parts[-1][:-3]
    return tuple(parts[:-1] + ([] if stem == "mod" else [stem]))


def is_test_path(rel):
    parts = rel.split("/")
    return parts[-1] == "tests.rs" or "tests" in parts[:-1]


class CrateModel:
    def __init__(self):
        self.files = {}  # path relative to the workspace root -> (module path, FileScan)
        self.modules = {()}  # every module path (file, dir or inline), test code excluded

    def top_level(self):
        return {m[0] for m in self.modules if m}


def build_crate(crate_dir, rel_dir):
    """Scan every non-test .rs file under crate_dir/src. rel_dir (the crate
    dir relative to the workspace root) prefixes the paths in messages."""
    cm = CrateModel()
    src = os.path.join(crate_dir, "src")
    scans = {}
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted(d for d in dirnames if d != "tests")
        for fn in sorted(filenames):
            if not fn.endswith(".rs"):
                continue
            full = os.path.join(dirpath, fn)
            rel_src = os.path.relpath(full, src).replace(os.sep, "/")
            if is_test_path(rel_src):
                continue
            try:
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                continue  # deleted mid-run by a concurrent edit, or not text
            mp = file_module_path(rel_src)
            rel = os.path.join(rel_dir, "src", rel_src).replace(os.sep, "/")
            scans[rel] = (mp, scan(lex(text), mp))
    test_roots = set()
    for mp, fs in scans.values():
        if fs.file_is_test:
            test_roots.add(mp)
        test_roots.update(fs.test_mods)

    def under_test(mp):
        return any(r and mp[: len(r)] == r for r in test_roots)

    for rel, (mp, fs) in scans.items():
        if fs.file_is_test or under_test(mp):
            continue
        cm.files[rel] = (mp, fs)
        for k in range(1, len(mp) + 1):
            cm.modules.add(mp[:k])
        cm.modules.update(im for im in fs.inline_mods if not under_test(im))
    return cm


# ---------------------------------------------------------------------------
# Resolution: a written path -> the module the named item actually lives in.
# ---------------------------------------------------------------------------


class Resolver:
    def __init__(self, cm):
        self.cm = cm
        self.imports = defaultdict(dict)  # scope -> name -> (scope, segs)
        for mp, fs in cm.files.values():
            for scope, binding, segs in fs.imports:
                self.imports[scope][binding] = (scope, segs)

    def to_abs(self, scope, segs, depth=0):
        """The absolute path (list, from the crate root) that `segs`, written
        in `scope`, names; None when it names something outside this crate."""
        head = segs[0]
        if head == "crate":
            return list(segs[1:])
        if head == "super":
            p, k = list(scope), 0
            while k < len(segs) and segs[k] == "super":
                if not p:
                    return None
                p.pop()
                k += 1
            return p + list(segs[k:])
        if head == "self":
            return list(scope) + list(segs[1:])
        if head == "::":
            return None
        if tuple(scope) + (head,) in self.cm.modules:
            return list(scope) + list(segs)
        imp = self.imports.get(tuple(scope), {}).get(head)
        if imp is not None and depth < 8 and imp[1] != list(segs):
            base = self.to_abs(imp[0], imp[1], depth + 1)
            if base is not None:
                return base + list(segs[1:])
        return None

    def canonical(self, abs_segs, depth=0):
        """Walk an absolute path through the module tree, following `use`
        re-exports, to the module the item is defined in."""
        m = ()
        for k, s in enumerate(abs_segs):
            if s == "*":
                break
            if m + (s,) in self.cm.modules:
                m = m + (s,)
                continue
            imp = self.imports.get(m, {}).get(s)
            if imp is not None and depth < 8:
                base = self.to_abs(imp[0], imp[1], depth + 1)
                if base is not None:
                    return self.canonical(base + list(abs_segs[k + 1 :]), depth + 1)
            break
        return m

    def extern_head(self, scope, segs):
        """The first segment of a path that leaves this crate, if any."""
        head = segs[0]
        if head == "::":
            return segs[1] if len(segs) > 1 else None
        if head in ("crate", "super", "self") or tuple(scope) + (head,) in self.cm.modules:
            return None
        return head


def resolve_key(modpath, keys):
    """The most specific declared module key covering modpath ('crate' for
    the root); None when no declared key covers it."""
    if not modpath:
        return "crate"
    for k in range(len(modpath), 0, -1):
        key = "::".join(modpath[:k])
        if key in keys:
            return key
    return None


# ---------------------------------------------------------------------------
# A minimal JSON Schema (draft 2020-12) validator for the keywords the schema
# uses. An unknown keyword is an error, so the schema can never quietly
# promise more than this validator checks.
# ---------------------------------------------------------------------------

SCHEMA_ANNOTATIONS = {"$schema", "$id", "$defs", "$comment", "title", "description", "default", "examples"}
SCHEMA_KEYWORDS = SCHEMA_ANNOTATIONS | {
    "$ref", "type", "properties", "required", "additionalProperties", "patternProperties",
    "propertyNames", "minProperties", "items", "minItems", "uniqueItems", "minLength",
    "pattern", "enum", "const", "oneOf", "anyOf",
}
JSON_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "null": lambda v: v is None,
}


def validate_schema(value, schema, root=None, where="$"):
    """Return a list of 'where: problem' strings (empty when valid)."""
    root = schema if root is None else root
    if schema is True:
        return []
    if schema is False:
        return [f"{where}: not allowed here"]
    errs = []
    unknown = sorted(set(schema) - SCHEMA_KEYWORDS)
    if unknown:
        return [f"{where}: schema uses unsupported keyword(s) {unknown}"]
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            return [f"{where}: only local $ref is supported, got {ref}"]
        target = root
        for part in ref[2:].split("/"):
            target = target[part]
        errs += validate_schema(value, target, root, where)
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(JSON_TYPES[t](value) for t in types):
            return errs + [f"{where}: expected {'/'.join(types)}, got {type(value).__name__}"]
    same = lambda a, b: json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)  # true is not 1
    if "const" in schema and not same(value, schema["const"]):
        errs.append(f"{where}: must be {json.dumps(schema['const'])}")
    if "enum" in schema and not any(same(value, e) for e in schema["enum"]):
        errs.append(f"{where}: must be one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errs.append(f"{where}: must be at least {schema['minLength']} characters")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append(f"{where}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errs.append(f"{where}: needs at least {schema['minItems']} item(s)")
        if schema.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            errs.append(f"{where}: items must be unique")
        if "items" in schema:
            for k, item in enumerate(value):
                errs += validate_schema(item, schema["items"], root, f"{where}[{k}]")
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            errs.append(f"{where}: needs at least {schema['minProperties']} propert(ies)")
        for req in schema.get("required", []):
            if req not in value:
                errs.append(f"{where}: missing required property {req!r}")
        props = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        for key, sub in value.items():
            if "propertyNames" in schema:
                errs += validate_schema(key, schema["propertyNames"], root, f"{where} key {key!r}")
            matched = False
            if key in props:
                matched = True
                errs += validate_schema(sub, props[key], root, f"{where}.{key}")
            for pat, psch in patterns.items():
                if re.search(pat, key):
                    matched = True
                    errs += validate_schema(sub, psch, root, f"{where}.{key}")
            if not matched and "additionalProperties" in schema:
                errs += validate_schema(sub, schema["additionalProperties"], root, f"{where}.{key}")
    for kw in ("oneOf", "anyOf"):
        if kw in schema:
            passing = [s for s in schema[kw] if not validate_schema(value, s, root, where)]
            if kw == "anyOf" and not passing:
                errs.append(f"{where}: matches none of the allowed shapes")
            if kw == "oneOf" and len(passing) != 1:
                errs.append(f"{where}: must match exactly one allowed shape (matched {len(passing)})")
    return errs


def load_json_strict(path):
    """json.load, but a duplicate key is an error instead of last-one-wins
    (a duplicated module key would silently drop a declaration)."""

    def pairs(items):
        seen = {}
        for k, v in items:
            if k in seen:
                raise ValueError(f"duplicate key {k!r} in {path}")
            seen[k] = v
        return seen

    with open(path, encoding="utf-8") as fh:
        return json.load(fh, object_pairs_hook=pairs)


# ---------------------------------------------------------------------------
# The lint
# ---------------------------------------------------------------------------

DEP_KINDS = {None: "normal", "normal": "normal", "build": "build", "dev": "dev"}


def cargo_metadata(root):
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
        cwd=root, check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def tags_match(tags, patterns):
    return any(fnmatch.fnmatchcase(t, p) for t in tags for p in patterns)


def fmt_tags(tags):
    return "[" + ", ".join(tags) + "]"


def fmt_locs(locs, limit=3):
    lines = [f"      {loc}" for loc in locs[:limit]]
    if len(locs) > limit:
        lines.append(f"      ... and {len(locs) - limit} more")
    return "\n".join(lines)


def tarjan(nodes, edges):
    """Strongly connected components (iterative Tarjan)."""
    index, low, on, stack, out = {}, {}, set(), [], []
    counter = [0]
    adj = defaultdict(list)
    for a, b in edges:
        adj[a].append(b)
    for start in sorted(nodes):
        if start in index:
            continue
        work = [(start, iter(sorted(adj[start])))]
        index[start] = low[start] = counter[0]
        counter[0] += 1
        stack.append(start)
        on.add(start)
        while work:
            node, it = work[-1]
            pushed = False
            for nxt in it:
                if nxt not in index:
                    index[nxt] = low[nxt] = counter[0]
                    counter[0] += 1
                    stack.append(nxt)
                    on.add(nxt)
                    work.append((nxt, iter(sorted(adj[nxt]))))
                    pushed = True
                    break
                if nxt in on:
                    low[node] = min(low[node], index[nxt])
            if pushed:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == node:
                        break
                out.append(sorted(comp))
    return out


def as_list(v):
    return v if isinstance(v, list) else [v]


class Result:
    def __init__(self):
        self.errors = []
        self.crates = 0
        self.modules = 0
        self.module_edges = 0
        self.crate_edges = 0
        self.exception_entries = 0
        self.exception_edges = 0
        self.graph = {}  # project -> {(from module, to module): [locations]}

    @property
    def ok(self):
        return not self.errors


def cargo_line(ws_root, manifest, dep):
    """'path:line' of the line declaring `dep` in a Cargo.toml, for messages."""
    pat = re.compile(rf"^\s*(\[[a-z-]*dependencies\.{re.escape(dep)}\]|{re.escape(dep)}\s*(=|\.))")
    try:
        with open(os.path.join(ws_root, manifest), encoding="utf-8") as fh:
            for k, line in enumerate(fh, 1):
                if pat.match(line):
                    return f"{manifest}:{k}"
    except OSError:
        pass
    return manifest


def run(root, metadata=None, manifest="architecture.json", schema="architecture.schema.json"):
    """Lint the workspace at `root` against its architecture.json. Returns a
    Result whose .errors lists every disagreement between manifest and code.
    `metadata` (cargo metadata JSON) is fetched with cargo when not given."""
    res = Result()
    err = res.errors.append
    root = os.path.abspath(root)

    # -- 0. the manifest parses (no duplicate keys) and matches its schema ---
    try:
        arch = load_json_strict(os.path.join(root, manifest))
        schema_doc = load_json_strict(os.path.join(root, schema))
    except (OSError, ValueError) as e:
        err(f"cannot load {manifest} / {schema}: {e}")
        return res
    problems = validate_schema(arch, schema_doc)
    if problems:
        res.errors.extend(f"{manifest} does not match {schema}: {p}" for p in problems)
        return res
    if arch["$schema"] != "./" + schema:
        err(f"{manifest}: \"$schema\" must be \"./{schema}\" so editors validate it")
    projects = arch["projects"]

    # -- 1. projects == workspace members, roots == manifest dirs -----------
    meta = metadata if metadata is not None else cargo_metadata(root)
    ws_root = os.path.abspath(meta.get("workspace_root", root))
    members = set(meta["workspace_members"])
    pkgs = {p["name"]: p for p in meta["packages"] if p["id"] in members}
    crate_rel = {
        name: os.path.relpath(os.path.dirname(p["manifest_path"]), ws_root).replace(os.sep, "/")
        for name, p in pkgs.items()
    }
    res.crates = len(pkgs)
    for name in sorted(set(pkgs) - set(projects)):
        err(f"crate {name} ({crate_rel[name]}) is a workspace member but is not declared in {manifest} "
            f"projects - declare it with its root, a description, tags and modules")
    for name in sorted(set(projects) - set(pkgs)):
        err(f"project {name} is declared in {manifest} but is not a workspace member (renamed or "
            f"removed?) - delete or rename the declaration")
    live = sorted(set(pkgs) & set(projects))
    for name in live:
        if projects[name]["root"] != crate_rel[name]:
            err(f"project {name}: root is {projects[name]['root']!r} but cargo metadata puts the crate at "
                f"{crate_rel[name]!r}")

    # -- exceptions: shape-check and index ----------------------------------
    def endpoint_problem(e):
        if e.startswith("extern:"):
            return None
        proj, _, mod = e.partition("::")
        if proj not in projects:
            return f"{e!r} names no declared project"
        if mod and mod not in projects[proj]["modules"]:
            return f"{e!r} names no declared module of {proj}"
        return None

    exc_pairs = {}  # (from, to) -> index into arch["exceptions"]
    for k, ex in enumerate(arch["exceptions"]):
        res.exception_entries += 1
        if not ex["reason"].strip():
            err(f"exceptions[{k}]: reason must say why the edge is tolerated and what would remove it")
        for a in as_list(ex["from"]):
            for b in as_list(ex["to"]):
                shape = endpoint_problem(a) or endpoint_problem(b)
                if not shape and a.startswith("extern:"):
                    shape = "an exception's \"from\" cannot be an external crate"
                if not shape and not b.startswith("extern:"):
                    a_mod, b_mod = "::" in a, "::" in b
                    if a_mod != b_mod or (a_mod and a.split("::", 1)[0] != b.split("::", 1)[0]):
                        shape = "must name two crates, or two modules of the same crate"
                if shape:
                    err(f"exceptions[{k}]: {a} -> {b}: {shape}")
                    continue
                if (a, b) in exc_pairs:
                    err(f"exceptions[{k}]: {a} -> {b} is already excepted by exceptions[{exc_pairs[(a, b)]}]")
                exc_pairs[(a, b)] = k
    res.exception_edges = len(exc_pairs)
    used, observed = set(), set()

    def excepted(a, b):
        if (a, b) in exc_pairs:
            used.add((a, b))
            return True
        return False

    def applies(c, tags, dep_kind):
        """A constraint applies to a source with these tags and, for a crate
        edge, to its dependency kind ('normal' | 'build' | 'dev'); a
        constraint without "kinds" applies to every kind. Module edges pass
        dep_kind=None (the schema allows "kinds" on depConstraints only)."""
        if not tags_match(tags, [c["sourceTag"]]):
            return False
        return dep_kind is None or dep_kind in c.get("kinds", set(DEP_KINDS.values()))

    def violations(src_tags, dst_tags, constraints, kind, dep_kind=None):
        """kind: 'Libs' (crate edges) or 'Modules' (module edges)."""
        noun = "crates" if kind == "Libs" else "modules"
        out = []
        for c in constraints:
            if not applies(c, src_tags, dep_kind):
                continue
            only, never = c.get(f"onlyDependOn{kind}WithTags"), c.get(f"notDependOn{kind}WithTags")
            src = c["sourceTag"] + (f" ({'/'.join(c['kinds'])} dependencies)" if "kinds" in c else "")
            if only is not None and not tags_match(dst_tags, only):
                out.append(f"violates: {src} may only depend on {noun} tagged "
                           f"{', '.join(only) or '(nothing)'}")
            if never is not None and tags_match(dst_tags, never):
                out.append(f"violates: {src} must not depend on {noun} tagged {', '.join(never)}")
        return out

    def banned_by(tags, pkg, constraints, dep_kind=None):
        for c in constraints:
            if applies(c, tags, dep_kind):
                for p in c.get("bannedExternalImports", []):
                    if fnmatch.fnmatchcase(pkg, p):
                        return c["sourceTag"], p
        return None

    # -- 2/3. crate edges (normal, build, dev) and external bans ------------
    dep_constraints = arch["depConstraints"]
    lib_names = {}  # project -> {crate name as written in code: package name}
    for name in live:
        proj = projects[name]
        toml = os.path.join(crate_rel[name], "Cargo.toml")
        lib_names[name] = {}
        for dep in pkgs[name]["dependencies"]:
            kind = DEP_KINDS.get(dep.get("kind"), str(dep.get("kind")))
            dname = dep["name"]
            lib_names[name][(dep.get("rename") or dname).replace("-", "_")] = dname
            if dname in pkgs and dep.get("path"):
                res.crate_edges += 1
                observed.add((name, dname))
                if dname not in projects:
                    continue
                target = projects[dname]
                problems = violations(proj["tags"], target["tags"], dep_constraints, "Libs", kind)
                if target.get("devDependencyOnly") and kind != "dev":
                    problems.append(f"violates: {dname} is devDependencyOnly, but this is a {kind} dependency")
                if problems and not excepted(name, dname):
                    err(f"crate edge {name} -> {dname} ({kind} dependency, {cargo_line(ws_root, toml, dname)}) is not "
                        f"allowed:\n    {name} {fmt_tags(proj['tags'])} -> {dname} {fmt_tags(target['tags'])}\n"
                        + "\n".join(f"    - {p}" for p in problems))
            elif kind in ("normal", "build"):
                observed.add((name, f"extern:{dname}"))
                ban = banned_by(proj["tags"], dname, dep_constraints, kind)
                if ban and not excepted(name, f"extern:{dname}"):
                    err(f"crate {name} {fmt_tags(proj['tags'])} has a {kind} dependency on {dname} "
                        f"({cargo_line(ws_root, toml, dname)}), banned for {ban[0]} by bannedExternalImports {ban[1]!r}")

    # -- 4..6. modules, module edges, cycles, per crate ---------------------
    for name in live:
        proj = projects[name]
        declared = proj["modules"]
        keys = set(declared)
        res.modules += len(keys)
        crate_dir = os.path.join(ws_root, crate_rel[name])
        cm = build_crate(crate_dir, crate_rel[name])

        # 4. completeness in both directions
        for m in sorted(cm.top_level() - keys):
            files = sorted(rel for rel, (mp, _) in cm.files.items() if mp[:1] == (m,))
            err(f"{name}: module {m!r} ({files[0] if files else crate_rel[name] + '/src'}) exists but is not "
                f"declared in {manifest} projects.{name}.modules - declare it with tags")
        if "crate" not in keys:
            err(f"{name}: modules must declare \"crate\" (the code in lib.rs / main.rs itself)")
        for key in sorted(keys - {"crate"}):
            if tuple(key.split("::")) not in cm.modules:
                err(f"{name}: module {key!r} is declared in {manifest} but no such (non-test) module exists "
                    f"under {crate_rel[name]}/src - renamed or removed? Delete or rename the declaration")

        # 5. module edges and module-level external crates
        resolver = Resolver(cm)
        edges = defaultdict(list)
        externs = defaultdict(list)  # (module key, package) -> locations
        template_dir = os.path.join(crate_dir, "templates")
        for rel, (mp, fs) in sorted(cm.files.items()):
            refs = [(f"{rel}:{line}", scope, segs) for line, scope, segs, _ in fs.refs]
            for line, scope, tpl in fs.templates:
                try:
                    trefs = template_refs(template_dir, tpl)
                except (OSError, UnicodeDecodeError) as e:
                    err(f"{name}: {rel}:{line} names template {tpl!r}, which the lint cannot read under "
                        f"{crate_rel[name]}/templates ({e.__class__.__name__}) - its references would go unchecked")
                    continue
                for tfile, tline, segs in trefs:
                    trel = os.path.relpath(tfile, ws_root).replace(os.sep, "/")
                    refs.append((f"{trel}:{tline} (template of {rel}:{line})", scope, segs))
            for where, scope, segs in refs:
                src_key = resolve_key(scope, keys)
                if src_key is None:
                    continue  # its top-level module is undeclared: reported above
                loc = f"{where}  {'::'.join(segs)}"
                absp = resolver.to_abs(scope, segs)
                if absp is None:
                    pkg = lib_names[name].get(resolver.extern_head(scope, segs) or "")
                    if pkg:
                        externs[(src_key, pkg)].append(loc)
                        # A sibling workspace crate is also recorded per top-level
                        # module ("chalk-model::repository"), so a module tier can
                        # ban one module of a crate it otherwise uses.
                        rest = segs[2:] if segs[0] == "::" else segs[1:]
                        if pkg in pkgs and rest and rest[0] != "*":
                            externs[(src_key, f"{pkg}::{rest[0]}")].append(loc)
                    continue
                dst_key = resolve_key(resolver.canonical(absp), keys)
                if dst_key is not None and dst_key != src_key:
                    edges[(src_key, dst_key)].append(loc)
        res.graph[name] = dict(edges)
        res.module_edges += len(edges)
        observed.update((f"{name}::{a}", f"{name}::{b}") for a, b in edges)
        observed.update((f"{name}::{k}", f"extern:{p}") for k, p in externs)
        constraints = arch["moduleConstraints"] + proj.get("moduleConstraints", [])

        def mtags(key):
            return declared[key]["tags"] if key in declared else []

        # An excepted edge is needed while it violates a constraint or lies on
        # a cycle (both ends in one SCC of the full graph).
        comp_of = {}
        for comp in tarjan(keys | {x for e in edges for x in e}, list(edges)):
            for node in comp:
                comp_of[node] = comp[0]
        for (a, b), locs in sorted(edges.items()):
            problems = violations(mtags(a), mtags(b), constraints, "Modules")
            pair = (f"{name}::{a}", f"{name}::{b}")
            if pair in exc_pairs and (problems or comp_of[a] == comp_of[b]):
                used.add(pair)
            elif problems:
                err(f"{name}: module edge {a} -> {b} is not allowed:\n"
                    f"    {a} {fmt_tags(mtags(a))} -> {b} {fmt_tags(mtags(b))}\n"
                    + "\n".join(f"    - {p}" for p in problems) + "\n" + fmt_locs(locs))
        for (key, pkg), locs in sorted(externs.items()):
            ban = banned_by(mtags(key), pkg, constraints)
            if ban and not excepted(f"{name}::{key}", f"extern:{pkg}"):
                err(f"{name}: module {key} {fmt_tags(mtags(key))} uses crate {pkg}, banned for {ban[0]} "
                    f"modules by bannedExternalImports {ban[1]!r}\n" + fmt_locs(locs))

        # 6. no cycles once excepted edges are removed
        kept = sorted(e for e in edges if (f"{name}::{e[0]}", f"{name}::{e[1]}") not in exc_pairs)
        for comp in tarjan(keys | {x for e in edges for x in e}, kept):
            if len(comp) < 2:
                continue
            inside = set(comp)
            lines = [f"    {a} -> {b}\n{fmt_locs(edges[(a, b)], 2)}" for a, b in kept if a in inside and b in inside]
            err(f"{name}: dependency cycle between modules {', '.join(comp)} - break it (or, with a reason "
                f"and a plan, list one of its edges in exceptions):\n" + "\n".join(lines))

    # -- 7. exceptions are a ratchet: every one must still be needed --------
    for (a, b), k in sorted(exc_pairs.items(), key=lambda kv: (kv[1], kv[0])):
        if (a, b) in used:
            continue
        why = ("that edge no longer exists" if (a, b) not in observed else
               "that edge no longer violates a constraint or closes a cycle")
        err(f"exceptions[{k}]: {a} -> {b} is stale: {why}. Delete it from {manifest} - the list only shrinks.")
    return res


def print_graph(res, project=None):
    for name, edges in sorted(res.graph.items()):
        if project and name != project:
            continue
        print(f"{name}:")
        for (a, b), locs in sorted(edges.items()):
            print(f"  {a} -> {b}  ({len(locs)} reference(s), first at {locs[0].split('  ')[0]})")


USAGE = "usage: scripts/architecture-lint.sh [--graph [crate]]"


def main(argv):
    args = argv[1:]
    if args and (args[0] != "--graph" or len(args) > 2):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        res = run(os.getcwd())
    except subprocess.CalledProcessError as e:
        print(f"architecture-lint: `cargo metadata` failed:\n{e.stderr}", file=sys.stderr)
        return 1
    if args:
        print_graph(res, args[1] if len(args) > 1 else None)
    if not res.ok:
        print(f"architecture-lint: {len(res.errors)} problem(s) - architecture.json and the code disagree.\n"
              f"Fix the code, or change architecture.json deliberately (a new module needs tags; a new "
              f"exception needs a reason and the refactor that removes it).", file=sys.stderr)
        for e in res.errors:
            print(f"  ✗ {e}", file=sys.stderr)
        return 1
    print(f"✓ architecture-lint passed: {res.crates} crates, {res.modules} modules, {res.module_edges} module "
          f"edges and {res.crate_edges} crate edges checked; {res.exception_entries} documented exceptions "
          f"covering {res.exception_edges} edges.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
PYEOF
