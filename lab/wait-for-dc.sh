#!/usr/bin/env bash
# Wait until the DC answers LDAP and Kerberos, and the container is healthy.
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
    echo "[!] Timed out waiting for the DC. Container logs:" >&2
    "${COMPOSE[@]}" logs --tail=120 >&2 || true
    exit 1
  fi
  sleep 2
done

echo "[*] Ports are open - waiting for the LAB.LOCAL naming context"
for _ in $(seq 1 60); do
  if "${COMPOSE[@]}" exec -T dc \
      ldbsearch -H /var/lib/samba/private/sam.ldb -b "DC=lab,DC=local" \
      -s base "(objectClass=*)" sAMAccountName >/dev/null 2>&1; then
    echo "[+] DC is serving the LAB.LOCAL naming context"
    exit 0
  fi
  sleep 2
done

echo "[!] Samba is listening but the naming context is not ready" >&2
"${COMPOSE[@]}" logs --tail=120 >&2 || true
exit 1
