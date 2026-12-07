#!/usr/bin/env bash
# Lab 09 - Ticket forensics: tell a KDC-issued TGT from a forged one.
#
# Playbook: section 8 (persistence) and section 11 (detection).
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "$(dirname "$HERE")/_lib.sh"

LAB_ID="09"
LAB_SLUG="ticket-analysis-detection"
LAB_TITLE="Ticket forensics: KDC-issued vs forged Kerberos tickets"
LAB_SECTIONS="8,11"
evidence_init "$HERE/evidence"
require_lab

CEO_PASS="Pwn3d!Ceo2026"
WORK="$HERE/work"
mkdir -p "$WORK"
rm -f "$WORK"/*.ccache 2>/dev/null || true

{
  banner "9.1 Obtain a legitimate TGT from the KDC (reference ticket)"
  ( cd "$WORK" && imp getTGT "$DOMAIN/ceo:$CEO_PASS" -dc-ip "$DC_IP" 2>&1 ) || true
  echo
  ls -l "$WORK"/*.ccache 2>/dev/null || echo "[!] no ccache written"
} 2>&1 | tee "$EVIDENCE/01-legit-tgt.txt"

LEGIT_CC="$(find "$WORK" -maxdepth 1 -name '*.ccache' | head -n1)"
GOLDEN_CC="$ROOT/labs/07-golden-ticket/work/Administrator.ccache"
SILVER_CC="$ROOT/labs/08-silver-ticket/work/Administrator.ccache"

MISSING=0
[ -n "$LEGIT_CC" ] && [ -f "$LEGIT_CC" ] || { echo "[!] no legitimate TGT"; MISSING=1; }
[ -f "$GOLDEN_CC" ] || { echo "[!] missing lab 07 cache"; MISSING=1; }
[ -f "$SILVER_CC" ] || { echo "[!] missing lab 08 cache"; MISSING=1; }
if [ "$MISSING" -ne 0 ]; then
  check_fail "All three ticket caches available" "run labs 07 and 08 first"
  finish_lab "Ticket comparison needs the caches produced by labs 07 and 08."
  exit 1
fi

{
  banner "9.2 Parse all three caches (text extracts only)"
  echo "### legitimate TGT (KDC-issued, from ceo's password)"
  "$PYTHON" "$ROOT/tools/parse_ccache.py" "$LEGIT_CC" \
    --json-out "$EVIDENCE/01-legit-tgt.json" 2>&1 || true
  echo
  echo "### golden ticket (forged with the krbtgt key)"
  "$PYTHON" "$ROOT/tools/parse_ccache.py" "$GOLDEN_CC" \
    --json-out "$EVIDENCE/02-golden-tgt.json" 2>&1 || true
  echo
  echo "### silver ticket (forged with the DC machine key)"
  "$PYTHON" "$ROOT/tools/parse_ccache.py" "$SILVER_CC" \
    --json-out "$EVIDENCE/03-silver-ticket.json" 2>&1 || true
} 2>&1 | tee "$EVIDENCE/02-parsed-caches.txt"

{
  banner "9.3 Compare structural indicators"
  "$PYTHON" - "$EVIDENCE" <<'PY' 2>&1
import json, os, sys
from datetime import datetime

ev = sys.argv[1]
files = {
    "legitimate (KDC)": "01-legit-tgt.json",
    "golden (forged)": "02-golden-tgt.json",
    "silver (forged)": "03-silver-ticket.json",
}

def load(name):
    with open(os.path.join(ev, name), encoding="utf-8") as fh:
        return json.load(fh)

def hours(start, end):
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.strptime(end, fmt) - datetime.strptime(start, fmt)).total_seconds() / 3600

rows, verdicts = [], {}
for label, name in files.items():
    data = load(name)
    creds = data["credentials"]
    servers = [c["server"] for c in creds]
    has_tgt = any(s.upper().startswith("KRBTGT/") for s in servers)
    lifetimes = [hours(c["start"], c["end"]) for c in creds]
    etypes = sorted({c["enctype"] for c in creds})
    rows.append((label, len(creds), has_tgt, ", ".join(servers),
                 max(lifetimes) if lifetimes else 0, ", ".join(etypes)))
    verdicts[label] = {
        "credentials": len(creds),
        "has_tgt": has_tgt,
        "servers": servers,
        "max_lifetime_hours": round(max(lifetimes), 2) if lifetimes else 0,
        "enctypes": etypes,
    }

print("| cache | creds | TGT | server principal(s) | max lifetime (h) | enctype |")
print("| --- | --- | --- | --- | --- | --- |")
for label, n, tgt, servers, life, etype in rows:
    print(f"| {label} | {n} | {'yes' if tgt else 'no'} | {servers} | {life:.0f} | {etype} |")

print()
legit = verdicts["legitimate (KDC)"]
golden = verdicts["golden (forged)"]
silver = verdicts["silver (forged)"]

indicators = {
    "legit_lifetime_within_policy": legit["max_lifetime_hours"] <= 24,
    "golden_lifetime_over_1000h": golden["max_lifetime_hours"] > 1000,
    "golden_has_tgt": golden["has_tgt"],
    "silver_has_no_tgt": not silver["has_tgt"],
    "silver_single_credential": silver["credentials"] == 1,
    "forged_use_rc4": any("rc4" in e for e in golden["enctypes"] + silver["enctypes"]),
    "legit_uses_aes": any("aes" in e for e in legit["enctypes"]),
}
print("Indicators:")
for key, value in indicators.items():
    print(f"  {'TRUE ' if value else 'FALSE'}  {key}")

payload = {"caches": verdicts, "indicators": indicators}
with open(os.path.join(ev, "04-indicators.json"), "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")

# A tiny triage routine: the rule a SOC analyst would apply to a collected cache.
def triage(name, data):
    credible = True
    if data["credentials"] == 1 and not data["has_tgt"] and data["servers"]:
        credible = False  # silver: no TGT, single service ticket
    if data["max_lifetime_hours"] > 1000:
        credible = False  # golden: abnormal lifetime
    return credible

with open(os.path.join(ev, "05-verdict.txt"), "w", encoding="utf-8") as fh:
    for label, data in verdicts.items():
        fh.write(f"{label}: {'consistent with normal Kerberos' if triage(label, data) else 'FORGED / anomalous'}\n")
    fh.write("\nNote: the verdict is derived from the cache structure only.\n")
    fh.write("A production rule must also correlate 4768/4769 events, because a\n")
    fh.write("careful attacker can set a realistic lifetime and keep a TGT.\n")
print()
print(open(os.path.join(ev, "05-verdict.txt"), encoding="utf-8").read().rstrip())
PY
} 2>&1 | tee "$EVIDENCE/04-comparison.md"

if [ "$(json_get "$EVIDENCE/04-indicators.json" indicators.legit_lifetime_within_policy 2>/dev/null)" = "True" ]; then
  check_pass "Legitimate TGT is within policy" "lifetime <= 24h"
else
  check_fail "Legitimate TGT is within policy" "unexpected lifetime on the KDC-issued ticket"
fi
if [ "$(json_get "$EVIDENCE/04-indicators.json" indicators.golden_lifetime_over_1000h 2>/dev/null)" = "True" ]; then
  check_pass "Golden ticket lifetime is anomalous" "10-year ticket vs a 10-hour policy"
else
  check_fail "Golden ticket lifetime is anomalous" "lifetime comparison failed"
fi
if [ "$(json_get "$EVIDENCE/04-indicators.json" indicators.silver_has_no_tgt 2>/dev/null)" = "True" ] && \
   [ "$(json_get "$EVIDENCE/04-indicators.json" indicators.silver_single_credential 2>/dev/null)" = "True" ]; then
  check_pass "Silver ticket is scoped to one service" "no TGT, one credential"
else
  check_fail "Silver ticket is scoped to one service" "silver cache structure unexpected"
fi
if grep -q "FORGED / anomalous" "$EVIDENCE/05-verdict.txt" 2>/dev/null && \
   grep -q "legitimate (KDC): consistent" "$EVIDENCE/05-verdict.txt" 2>/dev/null; then
  check_pass "Structural triage separates forged from issued" "two forged caches flagged, one KDC cache accepted"
else
  check_fail "Structural triage separates forged from issued" "verdict output did not match expectations"
fi

finish_lab "Compared a KDC-issued TGT with the golden and silver tickets: lifetime, TGT presence and service scope separate them."
