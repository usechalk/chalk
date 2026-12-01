#!/usr/bin/env bash
# Every line of shipped Rust is modelled by a TLA+ spec, and every spec is
# tied back to the code by a conformance test. This lint enforces both
# directions, with the file list DERIVED from the source tree (never a
# hand-maintained list, see AGENTS.md):
#
#  1. Every non-test .rs file under crates/*/src is claimed by at least one
#     `\* @covers <path>` line in some formal/tla/*.tla. A new module with no
#     spec fails here, which is what makes a spec part of "done" for a feature.
#     Exempt, by rule rather than by name:
#       - test code: files named tests.rs and anything under a tests/ dir
#       - crates/formal: the conformance tooling itself (unit-tested directly)
#       - pure wiring: files whose only items are `mod`/`use` declarations
#  2. Every @covers path exists, so a rename cannot leave a spec pointing at
#     nothing while the real file goes unclaimed.
#  3. Every checked spec (one with a .cfg) has at least one INVARIANT or
#     PROPERTY in its cfg, since a model with nothing to check proves nothing.
#  4. Every checked spec is loaded by at least one Rust test via
#     `Spec::load("<Module>")`, so it cannot drift from the code silently.
#  5. Modules without a .cfg must be marked `\* @library`, and no .cfg may be
#     orphaned from its .tla.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PYEOF'
import pathlib, re, sys

root = pathlib.Path(".")
spec_dir = root / "formal" / "tla"
errors = []

def strip_rust_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)

def is_pure_wiring(path: pathlib.Path) -> bool:
    body = strip_rust_comments(path.read_text())
    body = re.sub(r"#!?\[[^\]]*\]", "", body)  # attributes
    stmts = [s.strip() for s in body.split(";") if s.strip()]
    item = re.compile(r"^(pub(\([^)]*\))?\s+)?(mod\s+\w+|use\s+[^;]+|extern\s+crate\s+\w+(\s+as\s+\w+)?)$", re.S)
    return bool(stmts) and all(item.match(s) for s in stmts)

def in_scope(path: pathlib.Path) -> bool:
    parts = path.parts
    if parts[1] == "formal":
        return False
    if path.name == "tests.rs" or "tests" in parts[3:-1]:
        return False
    return True

sources = sorted(
    p for p in root.glob("crates/*/src/**/*.rs") if in_scope(p)
)
must_cover = {p.as_posix() for p in sources if not is_pure_wiring(p)}

# Rust test code that loads specs (outside the tooling crate itself).
loaded = set()
for p in root.glob("crates/**/*.rs"):
    if p.parts[1] == "formal":
        continue
    loaded.update(re.findall(r'Spec::load\(\s*"([A-Za-z0-9_]+)"\s*\)', p.read_text()))

covered = {}
tla_files = sorted(spec_dir.glob("*.tla")) if spec_dir.is_dir() else []
for cfg in sorted(spec_dir.glob("*.cfg")) if spec_dir.is_dir() else []:
    if not cfg.with_suffix(".tla").exists():
        errors.append(f"{cfg}: no matching .tla")

for tla in tla_files:
    name = tla.stem
    text = tla.read_text()
    if not re.search(rf"^-+\s*MODULE\s+{re.escape(name)}\s+-+", text, re.M):
        errors.append(f"{tla}: header must be `---- MODULE {name} ----`")
    is_library = re.search(r"^\\\*\s*@library\b", text, re.M) is not None
    covers = re.findall(r"^\\\*\s*@covers\s+(\S+)\s*$", text, re.M)
    for c in covers:
        if not pathlib.Path(c).is_file():
            errors.append(f"{tla}: @covers {c} does not exist")
        covered.setdefault(c, []).append(name)
    cfg = tla.with_suffix(".cfg")
    if is_library:
        if cfg.exists():
            errors.append(f"{tla}: marked @library but has {cfg.name}; libraries are not model-checked on their own")
        continue
    if not cfg.exists():
        errors.append(f"{tla}: no {cfg.name} (add one, or mark the module `\\* @library` if other specs EXTEND it)")
        continue
    if not covers:
        errors.append(f"{tla}: claims no source file; add `\\* @covers crates/...` lines for the code it models")
    cfg_text = re.sub(r"\\\*[^\n]*", "", cfg.read_text())
    if not re.search(r"^\s*(INVARIANTS?|PROPERTY|PROPERTIES)\b", cfg_text, re.M):
        errors.append(f"{cfg}: checks nothing; list at least one INVARIANT or PROPERTY")
    if name not in loaded:
        errors.append(
            f"{tla}: no Rust test calls Spec::load(\"{name}\"); add a conformance test "
            "asserting the code matches the spec's literal definitions"
        )

uncovered = sorted(must_cover - set(covered))
if uncovered:
    errors.append(
        f"{len(uncovered)} source file(s) are not modelled by any TLA+ spec "
        "(add `\\* @covers <path>` to the spec that models them, or write one):"
    )
    errors.extend(f"    {u}" for u in uncovered)

if errors:
    print("formal-coverage-lint: FAILED", file=sys.stderr)
    for e in errors:
        print(f"  {e}", file=sys.stderr)
    sys.exit(1)

checked = sum(1 for t in tla_files if t.with_suffix(".cfg").exists())
print(
    f"✓ formal-coverage-lint: {len(must_cover)} source files modelled by "
    f"{checked} checked spec(s) ({len(tla_files) - checked} library module(s)); "
    f"{len(sources) - len(must_cover)} pure-wiring file(s) exempt"
)
PYEOF
