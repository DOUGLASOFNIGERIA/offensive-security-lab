# Samba AD DC image for the offensive-security-lab.
#
# Real AD implementation: Kerberos KDC (88), LDAP (389/636), SMB (445),
# DNS (53), Global Catalog (3268/3269). Provisioned with deliberately
# vulnerable objects by provision.py.
#
# Lab use only. Never expose this container to an untrusted network.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    REALM=LAB.LOCAL \
    DOMAIN=LAB \
    ADMIN_PASS=Passw0rd!2026

RUN apt-get update && apt-get install -y --no-install-recommends \
        samba \
        samba-ad-dc \
        samba-common-bin \
        samba-ad-provision \
        ldb-tools \
        python3 \
        python3-samba \
        procps \
        ca-certificates \
        tzdata \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY provision.py   /usr/local/bin/provision.py
RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/provision.py

EXPOSE 53/tcp 53/udp 88/tcp 88/udp 135/tcp 139/tcp 389/tcp 445/tcp \
       464/tcp 464/udp 636/tcp 3268/tcp 3269/tcp

HEALTHCHECK --interval=5s --timeout=5s --retries=60 \
  CMD ldbsearch -H /var/lib/samba/private/sam.ldb -b "DC=lab,DC=local" \
      "(sAMAccountName=Administrator)" sAMAccountName | grep -q Administrator

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
