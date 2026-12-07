#!/usr/bin/env bash
# Run every lab solver in order, then sanitise and build the report.
# Intended for CI and for `make solve` against a local lab.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1

if command -v docker >/dev/null 2>&1 && docker compose -f lab/docker-compose.yml ps --quiet 2>/dev/null | grep -q .; then
  echo "[*] Lab container detected"
else
  echo "[!] No running lab container; solvers will fail unless DC_IP points at a DC" >&2
fi

status=0
for dir in labs/[0-9][0-9]-*; do
  [ -f "${dir}/solve.sh" ] || continue
  echo
  echo "########## ${dir} ##########"
  if ! bash "${dir}/solve.sh"; then
    echo "[!] ${dir} reported a failure (evidence retained for triage)" >&2
    status=1
  fi
done

echo
echo "########## post-processing ##########"
python tools/sanitize.py || status=1
python tools/refresh_meta.py || status=1
python tools/build_report.py || status=1
python tools/update_readme.py || status=1

echo
if [ "${status}" -eq 0 ]; then
  echo "[+] All solvers completed"
else
  echo "[!] One or more solvers failed - inspect the evidence above"
fi
exit "${status}"
