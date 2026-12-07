#!/bin/bash
# Provision (once) and start the Samba AD DC in the foreground.
#
# The lab is deliberately disposable: the domain database lives inside the
# container and is destroyed with `docker compose down -v`.
set -euo pipefail

REALM="${REALM:-LAB.LOCAL}"
DOMAIN="${DOMAIN:-LAB}"
ADMIN_PASS="${ADMIN_PASS:-Passw0rd!2026}"
SAM_DB="/var/lib/samba/private/sam.ldb"

# Docker sets the container hostname, but Samba's provision resolves the FQDN
# before it writes its own DNS zone. Make the name resolvable up front.
if ! grep -qi 'dc01.lab.local' /etc/hosts; then
    printf '127.0.0.1\tdc01.lab.local dc01\n' >> /etc/hosts
fi

# Debian keeps the AD DC's LDB modules outside ldb's compiled-in search path,
# so provisioning (and any later `samba-tool`) must be told where they live.
# Exporting the variable in this shell is not enough: `docker compose exec`
# starts a fresh process, so wrap samba-tool for the whole container lifetime.
for dir in /usr/lib/*/samba/ldb /usr/lib/samba/ldb; do
    if [ -d "${dir}" ]; then
        export LDB_MODULES_PATH="${dir}"
        echo "[*] LDB_MODULES_PATH=${dir} ($(ls -1 "${dir}" | wc -l) modules)"
        cat > /usr/local/bin/samba-tool <<EOF
#!/bin/sh
export LDB_MODULES_PATH="\${LDB_MODULES_PATH:-${dir}}"
exec /usr/bin/samba-tool "\$@"
EOF
        chmod 0755 /usr/local/bin/samba-tool
        break
    fi
done

if [ ! -f "${SAM_DB}" ]; then
    echo "[*] Provisioning new Samba AD forest: ${REALM} (${DOMAIN})"
    rm -f /etc/samba/smb.conf

    # Provisioning stores SYSVOL ACLs in the security.NTACL xattr; if the
    # filesystem or the capability set forbids that, say so up front instead of
    # failing half way through the forest creation.
    python3 - <<'PY'
import os
probe = "/var/lib/samba/.xattr-probe"
open(probe, "w").close()
try:
    os.setxattr(probe, "security.NTACL", b"\x00")
    print("[*] security xattr probe: OK")
except OSError as exc:
    print(f"[!] security xattr probe FAILED: {exc}")
finally:
    os.unlink(probe)
PY

    samba-tool domain provision \
        --realm="${REALM}" \
        --domain="${DOMAIN}" \
        --adminpass="${ADMIN_PASS}" \
        --dns-backend=SAMBA_INTERNAL \
        --server-role=dc \
        --host-name=DC01 \
        --use-rfc2307 \
        --option="dns forwarder=1.1.1.1"

    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

    echo "[*] Creating lab objects"
    python3 /usr/local/bin/provision.py
else
    echo "[*] Existing domain database found, skipping provision"
fi

echo "[*] Starting samba (foreground)"
exec samba --foreground --no-process-group
