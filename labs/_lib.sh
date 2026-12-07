#!/usr/bin/env bash
# Shared helpers for the lab solvers. Source this, do not execute it.
#
# Everything here targets the disposable Samba AD lab only. The lab is built
# by lab/Dockerfile and provisioned by lab/provision.py; every account and
# password below exists only inside that container.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DC_IP="${DC_IP:-127.0.0.1}"
DC_HOST="${DC_HOST:-dc01.lab.local}"
DOMAIN="${DOMAIN:-LAB}"
REALM="${REALM:-LAB.LOCAL}"
BASE_DN="${BASE_DN:-DC=lab,DC=local}"
DNS_PORT="${DNS_PORT:-5353}"
ADMIN_USER="${ADMIN_USER:-Administrator}"
ADMIN_PASS="${ADMIN_PASS:-Passw0rd!2026}"
COMPOSE=(docker compose -f "$ROOT/lab/docker-compose.yml")

PYTHON="${PYTHON:-python3}"
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python

banner() { printf '\n=== %s ===\n\n' "$*"; }
step()   { printf '\n--- %s ---\n' "$*"; }
have()   { command -v "$1" >/dev/null 2>&1; }

# imp <ToolName> [args...] - resolve an Impacket example across installs.
# Prefer the pip console script, then a classic .py script, then the module.
imp() {
  local tool="$1"; shift
  if have "impacket-${tool}"; then
    "impacket-${tool}" "$@"
  elif have "${tool}.py"; then
    "${tool}.py" "$@"
  else
    "$PYTHON" -m "impacket.examples.${tool}" "$@"
  fi
}

port_open() {
  timeout 2 bash -c "</dev/tcp/${DC_IP}/$1" 2>/dev/null
}

require_lab() {
  if ! port_open 389; then
    cat >&2 <<EOF
[!] No LDAP service on ${DC_IP}:389.
    Start the lab first:  make lab
    Then re-run:          bash $0
EOF
    exit 1
  fi
  if ! port_open 88; then
    echo "[!] LDAP is up but Kerberos (88) is closed - is the DC still starting?" >&2
    exit 1
  fi
  # A published port accepts before Samba is listening, so confirm that LDAP
  # actually answers before a solver starts producing evidence.
  if "$PYTHON" -c 'import ldap3' >/dev/null 2>&1; then
    if ! "$PYTHON" "$ROOT/lab/ready-probe.py" --host "$DC_IP" --timeout 180; then
      echo "[!] ${DC_IP} accepts TCP but does not answer LDAP yet." >&2
      echo "    Wait for the DC to start (make lab) and re-run." >&2
      exit 1
    fi
  fi
}

dc_exec() { "${COMPOSE[@]}" exec -T dc "$@"; }

# Domain SID for ticket forging: prefer the DC itself, fall back to LDAP.
domain_sid() {
  local sid
  sid="$(dc_exec samba-tool domain sid 2>/dev/null | tr -d '\r' | tail -n1 || true)"
  sid="$(printf '%s' "$sid" | grep -oE 'S-1-5-21-[0-9-]+' || true)"
  if [ -n "$sid" ]; then
    printf '%s\n' "$sid"
    return 0
  fi
  "$PYTHON" "$ROOT/tools/sid_from_ldap.py" \
      --host "$DC_IP" --user "$ADMIN_USER" --password "$ADMIN_PASS" --base "$BASE_DN"
}

# --- evidence helpers -------------------------------------------------------
EVIDENCE="$ROOT/__unset__"
CHECKS="$ROOT/__unset__"

evidence_init() {
  EVIDENCE="$1"
  mkdir -p "$EVIDENCE"
  CHECKS="$EVIDENCE/checks.tsv"
  : > "$CHECKS"
}

check_pass() { printf 'PASS\t%s\t%s\n' "$1" "${2:-}" >> "$CHECKS"; }
check_fail() { printf 'FAIL\t%s\t%s\n' "$1" "${2:-}" >> "$CHECKS"; }

# finish_lab <summary>
# Derives status from checks.tsv and writes evidence/_meta.json.
# Set LAB_STATUS=reference for labs that are documented but not executed here
# (for example the ADCS lab, which needs a Windows CA).
finish_lab() {
  local summary="${1:-}"
  local status="${LAB_STATUS:-}"
  if [ -z "$status" ]; then
    if grep -q '^FAIL' "$CHECKS" 2>/dev/null; then
      status=fail
    elif grep -q '^PASS' "$CHECKS" 2>/dev/null; then
      status=pass
    else
      status=partial
    fi
  fi
  "$PYTHON" "$ROOT/tools/write_meta.py" \
    --lab "$LAB_ID" --slug "$LAB_SLUG" --title "$LAB_TITLE" \
    --status "$status" --summary "$summary" \
    --sections "$LAB_SECTIONS" --evidence-dir "$EVIDENCE"
  local rc=$?
  echo
  echo "============================================================"
  printf '[%s] lab %s - %s\n' "${status^^}" "$LAB_ID" "$LAB_TITLE"
  echo "============================================================"
  return "$rc"
}

# json_get <file> <dotted.path> [default]
json_get() {
  "$PYTHON" - "$@" <<'PY'
import json, sys
path, dotted = sys.argv[1], sys.argv[2]
default = sys.argv[3] if len(sys.argv) > 3 else ""
with open(path, encoding="utf-8") as fh:
    cur = json.load(fh)
for part in dotted.split("."):
    if isinstance(cur, list):
        cur = cur[int(part)]
    else:
        cur = cur.get(part, default)
    if cur in (None, ""):
        cur = default
print(cur)
PY
}

# Copy a file out of the DC container (used for provisioning evidence).
dc_copy() {
  local src="$1" dst="$2"
  "${COMPOSE[@]}" cp "dc:${src}" "$dst" >/dev/null 2>&1 || return 1
}
