#!/usr/bin/env bash
# Model-check every TLA+ spec in formal/tla with TLC.
#
#   scripts/tla-check.sh                 # every spec
#   scripts/tla-check.sh TicketLifecycle # one or more specs by module name
#   TLC_WORKERS=1 scripts/tla-check.sh X # cap TLC threads on a busy machine
#
# A spec is checked when it has a sibling .cfg; modules without one are
# libraries other specs EXTEND, and formal-coverage-lint.sh requires those to
# say so with `\* @library`. TLC failing for ANY reason (an invariant or
# property violation, a deadlock the cfg did not disable, a parse error, an
# unbounded model) fails this script.
#
# The TLA+ tools are PINNED by version and sha256, for the same reason
# rust-toolchain.toml and cargo-audit are: an unpinned checker means CI can go
# red on the tool's release day with no change of ours. v1.7.4 is a final,
# immutable release; v1.8.0 is a rolling pre-release whose jar is re-uploaded,
# so it cannot be checksum-pinned. Bump both values together, deliberately.
set -euo pipefail
cd "$(dirname "$0")/.."

TLA_VERSION="1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"
JAR="${TLA_TOOLS_JAR:-${XDG_CACHE_HOME:-$HOME/.cache}/chalk/tla2tools-${TLA_VERSION}.jar}"

if ! command -v java >/dev/null 2>&1; then
  echo "tla-check: java is required (any JRE 11+); install a JDK and retry" >&2
  exit 1
fi

sha_of() { sha256sum "$1" | cut -d' ' -f1; }

if [[ ! -f "$JAR" ]] || [[ "$(sha_of "$JAR")" != "$TLA_SHA256" ]]; then
  mkdir -p "$(dirname "$JAR")"
  tmp="$(mktemp "${JAR}.XXXXXX")"
  # GitHub release downloads redirect through short-lived signed URLs that
  # occasionally fail; retry rather than flake.
  ok=0
  for attempt in 1 2 3 4; do
    if curl -fsSL --retry 2 -o "$tmp" "$TLA_URL" && [[ "$(sha_of "$tmp")" == "$TLA_SHA256" ]]; then
      ok=1
      break
    fi
    sleep $((attempt * 2))
  done
  if [[ $ok -ne 1 ]]; then
    rm -f "$tmp"
    echo "tla-check: could not download tla2tools ${TLA_VERSION} with sha256 ${TLA_SHA256}" >&2
    exit 1
  fi
  mv "$tmp" "$JAR"
fi
JAR="$(cd "$(dirname "$JAR")" && pwd)/$(basename "$JAR")"

specs=()
if [[ $# -gt 0 ]]; then
  for name in "$@"; do
    name="${name%.tla}"
    name="${name##*/}"
    [[ -f "formal/tla/${name}.cfg" ]] || { echo "tla-check: no formal/tla/${name}.cfg" >&2; exit 1; }
    specs+=("$name")
  done
else
  while IFS= read -r cfg; do
    specs+=("$(basename "$cfg" .cfg)")
  done < <(find formal/tla -maxdepth 1 -name '*.cfg' | sort)
fi

if [[ ${#specs[@]} -eq 0 ]]; then
  echo "tla-check: no specs found in formal/tla" >&2
  exit 1
fi

meta="$(mktemp -d)"
logs="$(mktemp -d)"
trap 'rm -rf "$meta" "$logs"' EXIT

failed=()
total_start=$SECONDS
for spec in "${specs[@]}"; do
  start=$SECONDS
  log="$logs/${spec}.log"
  # -deadlock is NOT passed: deadlock checking stays on unless a cfg turns it
  # off with CHECK_DEADLOCK FALSE, which is then visible in review.
  # shellcheck disable=SC2086 # TLC_JAVA_OPTS is a word list on purpose
  if (cd formal/tla && java ${TLC_JAVA_OPTS:--Xmx2g} -XX:+UseParallelGC -Xss16m -cp "$JAR" tlc2.TLC \
        -workers "${TLC_WORKERS:-auto}" -metadir "$meta/$spec" -config "${spec}.cfg" "${spec}.tla") >"$log" 2>&1 \
     && grep -q "Model checking completed. No error has been found." "$log"; then
    states="$(grep -Eo '[0-9,]+ distinct states found' "$log" | tail -1 || true)"
    printf '  ok    %-40s %4ss  %s\n' "$spec" "$((SECONDS - start))" "$states"
  else
    printf '  FAIL  %-40s %4ss\n' "$spec" "$((SECONDS - start))"
    sed -n '/^Error\|^Parsing\|^Semantic\|violated\|^\*\*\*/,$p' "$log" | head -120 | sed 's/^/        /'
    failed+=("$spec")
  fi
done

echo
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "tla-check: ${#failed[@]} of ${#specs[@]} specs failed: ${failed[*]}" >&2
  exit 1
fi
echo "✓ tla-check: ${#specs[@]} specs model-checked clean in $((SECONDS - total_start))s (TLC ${TLA_VERSION})"
