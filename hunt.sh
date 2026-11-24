#!/usr/bin/env bash
# Scan files with the vendored agentic-attack YARA rules.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
RULES_DIR="$ROOT/rules"
STRINGS=0
DOCKER=0
PATHS=()

usage() {
  cat <<'EOF'
Usage: hunt.sh [--strings] [--docker] [path ...]

Scans each path with the vendored YARA rules. With no path, scans $HOME and /tmp.
Prints rule name, metadata, and file path. Exit 0 means no hits. Exit 1 means
at least one hit. Exit 2 means the scan could not run.

A hit is a lead, not a verdict. These rules are experimental.

--strings  Also print the matching strings. Those strings can be file contents.
--docker   Export each running container, scan the export, then delete it.
EOF
}

die() {
  printf 'hunt.sh: %s\n' "$1" >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --strings) STRINGS=1; shift ;;
    --docker) DOCKER=1; shift ;;
    --) shift; PATHS+=("$@"); break ;;
    -*) die "unknown option: $1" ;;
    *) PATHS+=("$1"); shift ;;
  esac
done

command -v yara >/dev/null 2>&1 || die "yara is not on PATH. Install YARA, then run this again."

if [ "${#PATHS[@]}" -eq 0 ]; then
  PATHS=("${HOME}" /tmp)
fi

YARA_ARGS=(-r -m)
if yara -h 2>&1 | grep -q -- '-w '; then
  YARA_ARGS+=(-w)
fi
if [ "$STRINGS" -eq 1 ]; then
  YARA_ARGS+=(-s)
fi

found=0
fail=0

scan_one() {
  local path=$1 abs err out rc
  if [ ! -e "$path" ]; then
    printf 'hunt.sh: skip missing path %s\n' "$path" >&2
    return 0
  fi
  abs=$(readlink -f -- "$path")
  err=$(mktemp)
  set +e
  out=$(cd "$RULES_DIR" && yara "${YARA_ARGS[@]}" index.yar "$abs" 2>"$err")
  rc=$?
  set -e
  if [ -s "$err" ]; then
    cat "$err" >&2
  fi
  rm -f "$err"
  if [ "$rc" -ne 0 ]; then
    printf 'hunt.sh: yara failed on %s (exit %s)\n' "$path" "$rc" >&2
    return 2
  fi
  if [ -n "$out" ]; then
    printf '%s\n' "$out"
    found=1
  fi
}

for path in "${PATHS[@]}"; do
  scan_one "$path" || fail=$?
done

if [ "$DOCKER" -eq 1 ]; then
  command -v docker >/dev/null 2>&1 || die "docker is not on PATH"
  ids=$(docker ps -q)
  if [ -z "$ids" ]; then
    echo "hunt.sh: no running containers" >&2
  fi
  for id in $ids; do
    name=$(docker inspect -f '{{.Name}}' "$id")
    name=${name#/}
    dest=$(mktemp -d)
    printf 'hunt.sh: exporting container %s\n' "$name" >&2
    docker export "$id" | tar -C "$dest" -xf -
    scan_one "$dest" || fail=$?
    rm -rf "$dest"
  done
fi

if [ "$fail" -ne 0 ]; then
  exit "$fail"
fi
if [ "$found" -eq 1 ]; then
  exit 1
fi
exit 0
