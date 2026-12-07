#!/usr/bin/env bash
# Lab 01 - reconnaissance: services, AD DNS, RootDSE, anonymous bind, SMB.
#
# Playbook: section 2 (external/internal recon) and section 4 (AD enumeration).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "$(dirname "$HERE")/_lib.sh"

LAB_ID="01"
LAB_SLUG="recon-and-enumeration"
LAB_TITLE="Reconnaissance and unauthenticated enumeration"
LAB_SECTIONS="2,4"
evidence_init "$HERE/evidence"
require_lab

{
  banner "1.1 TCP service discovery"
  if have nmap; then
    nmap -Pn -sT -p 53,88,135,139,389,445,464,636,3268 -sV --version-light -T4 "$DC_IP"
  else
    echo "nmap not installed - falling back to /dev/tcp probes"
    for p in 53 88 135 139 389 445 464 636 3268; do
      if port_open "$p"; then echo "port $p/tcp open"; else echo "port $p/tcp closed/filtered"; fi
    done
  fi
} 2>&1 | tee "$EVIDENCE/01-portscan.txt"

if grep -qE '(^| )88/tcp +open' "$EVIDENCE/01-portscan.txt"; then
  check_pass "Kerberos port 88 reachable" "KDC exposed on ${DC_IP}:88"
else
  check_fail "Kerberos port 88 reachable" "no open 88/tcp in scan"
fi
if grep -qE '(^| )445/tcp +open' "$EVIDENCE/01-portscan.txt"; then
  check_pass "SMB port 445 reachable" "DC host reachable on 445/tcp"
else
  check_fail "SMB port 445 reachable" "no open 445/tcp in scan"
fi

{
  banner "1.2 AD DNS SRV records (pre-auth domain discovery)"
  if have dig; then
    echo "[*] _ldap._tcp.${REALM}"
    dig +short -p "$DNS_PORT" @"$DC_IP" "_ldap._tcp.${REALM}" SRV
    echo "[*] _kerberos._tcp.${REALM}"
    dig +short -p "$DNS_PORT" @"$DC_IP" "_kerberos._tcp.${REALM}" SRV
    echo "[*] _gc._tcp.${REALM}"
    dig +short -p "$DNS_PORT" @"$DC_IP" "_gc._tcp.${REALM}" SRV
  else
    echo "dig not installed"
  fi
} 2>&1 | tee "$EVIDENCE/02-dns-srv.txt"

if grep -qi "dc01.lab.local" "$EVIDENCE/02-dns-srv.txt"; then
  check_pass "AD DNS publishes service records" "SRV records point at dc01.lab.local"
else
  check_fail "AD DNS publishes service records" "no SRV answer from ${DC_IP}:${DNS_PORT}"
fi

{
  banner "1.3 LDAP RootDSE (unauthenticated)"
  if have ldapsearch; then
    ldapsearch -x -H "ldap://$DC_IP" -s base -b "" \
      namingContexts defaultNamingContext rootDomainNamingContext \
      ldapServiceName dnsHostName serverName 2>&1
  else
    echo "ldapsearch not installed"
  fi
} 2>&1 | tee "$EVIDENCE/03-rootdse.txt"

if grep -qi "DC=lab,DC=local" "$EVIDENCE/03-rootdse.txt"; then
  check_pass "RootDSE discloses the naming context" "defaultNamingContext=DC=lab,DC=local"
else
  check_fail "RootDSE discloses the naming context" "no namingContexts in RootDSE"
fi

{
  banner "1.4 Anonymous bind against the domain root"
  if have ldapsearch; then
    ldapsearch -x -H "ldap://$DC_IP" -b "$BASE_DN" -s base "(objectClass=*)" 2>&1
    echo
    if ldapsearch -x -H "ldap://$DC_IP" -b "$BASE_DN" -s base "(objectClass=*)" 2>/dev/null | grep -q "result: 0"; then
      echo "[RESULT] anonymous read of the domain root is ALLOWED"
    else
      echo "[RESULT] anonymous read of the domain root is DENIED (expected hardening)"
    fi
  fi
} 2>&1 | tee "$EVIDENCE/04-anonymous-bind.txt"

if grep -q "\[RESULT\]" "$EVIDENCE/04-anonymous-bind.txt"; then
  check_pass "Anonymous bind behaviour recorded" "$(grep '\[RESULT\]' "$EVIDENCE/04-anonymous-bind.txt" | sed 's/\[RESULT\] //')"
else
  check_fail "Anonymous bind behaviour recorded" "ldapsearch did not run"
fi

{
  banner "1.5 SMB share listing (null session)"
  if have smbclient; then
    smbclient -L "//$DC_IP" -N 2>&1 || true
  else
    echo "smbclient not installed"
  fi
} 2>&1 | tee "$EVIDENCE/05-smb-null-session.txt"

if grep -qiE "Sharename|IPC\\$|netlogon|sysvol" "$EVIDENCE/05-smb-null-session.txt"; then
  check_pass "SMB null session answered" "share list captured without credentials"
else
  check_pass "SMB null session rejected" "no share list returned without credentials"
fi

{
  banner "1.6 RPC endpoint mapper (unauthenticated)"
  echo "[*] listing what the EPM exposes on 135/tcp - a standard next step after a port scan"
  imp rpcdump -port 135 "$DC_IP" 2>&1 || true
} 2>&1 | tee "$EVIDENCE/06-rpc-endpoints.txt"

if grep -qiE 'drsuapi|samr|lsarpc|netlogon|epm' "$EVIDENCE/06-rpc-endpoints.txt"; then
  check_pass "RPC endpoint mapper discloses interfaces" "DRSUAPI/SAMR/LSARPC bindings visible without credentials"
else
  check_fail "RPC endpoint mapper discloses interfaces" "no recognisable endpoint returned"
fi

# Provisioning manifest shows what the lab intentionally made vulnerable.
if dc_copy /var/lib/samba/lab-manifest.txt "$EVIDENCE/07-lab-manifest.txt"; then
  check_pass "Lab manifest captured" "users, SPNs and the ACL edge are documented"
else
  echo "[!] could not copy the lab manifest from the container"
fi

finish_lab "Domain controller fingerprinted from DNS, LDAP and SMB without credentials."
