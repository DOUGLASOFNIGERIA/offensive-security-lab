#!/usr/bin/env bash
# Wait until the DC genuinely answers LDAP and Kerberos.
#
# A Docker published port accepts connections before the container process is
# listening, so a plain TCP probe (or an ldbsearch against the on-disk sam.ldb)
# can succeed while Samba is still starting. The readiness gate therefore uses
# lab/ready-probe.py, which speaks LDAP on the same ports the solvers use.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE=(docker compose -f "$HERE/docker-compose.yml")
DC_IP="${DC_IP:-127.0.0.1}"
DEADLINE=$((SECONDS + 420))

port_open() {
  timeout 2 bash -c "</dev/tcp/${DC_IP}/$1" 2>/dev/null
}

echo "[*] Waiting for the lab DC on ${DC_IP} (LDAP 389, Kerberos 88, SMB 445)"
until port_open 389 && port_open 88 && port_open 445; do
  if [ "${SECONDS}" -gt "${DEADLINE}" ]; then
    echo "[!] Timed out waiting for the DC to open its ports. Container logs:" >&2
    "${COMPOSE[@]}" ps >&2 || true
    "${COMPOSE[@]}" logs --tail=120 >&2 || true
    exit 1
  fi
  sleep 2
done

echo "[*] Ports accept connections - waiting for Samba to actually serve LDAP"
PROBE=(python3 "$HERE/ready-probe.py" --host "$DC_IP")
if ! command -v python3 >/dev/null 2>&1; then
  PROBE=()
  echo "[!] python3 is unavailable; falling back to the TCP check only" >&2
fi

if [ "${#PROBE[@]}" -gt 0 ]; then
  if ! "${PROBE[@]}" --timeout 300; then
    echo "[!] Samba never answered LDAP. Container logs:" >&2
    "${COMPOSE[@]}" ps >&2 || true
    "${COMPOSE[@]}" logs --tail=200 >&2 || true
    exit 1
  fi
else
  for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T dc \
        samba-tool domain info 127.0.0.1 >/dev/null 2>&1; then
      echo "[+] DC answers samba-tool domain info"
      exit 0
    fi
    sleep 2
  done
  echo "[!] Samba is listening but not answering. Container logs:" >&2
  "${COMPOSE[@]}" logs --tail=120 >&2 || true
  exit 1
fi

echo "[+] DC is ready for the lab solvers"
