# Remediation - Reconnaissance and unauthenticated enumeration

## Reduce the exposed surface

- **Do not publish AD services to untrusted networks.** A DC needs 88/389/445/464
  from domain members, not from the internet. Segment management interfaces and
  restrict 445/389/636 with host firewalls.
- **Disable SMB null sessions** (Windows: `RestrictNullSessAccess=1`,
  `RestrictAnonymous=1`). On Samba:

  ```ini
  [global]
  restrict anonymous = 2
  ntlm auth = ntlmv2-only
  server signing = mandatory
  ```

- **Require LDAP signing and channel binding** on DCs. This does not stop
  RootDSE reads (which are unauthenticated by design) but blocks relay and
  anonymous modification paths.
- **Minimise LDAP anonymous read.** Keep the RootDSE available for clients but
  restrict directory reads to authenticated principals (Windows:
  `dsHeuristics` anonymous bind restrictions; Samba: `restrict anonymous = 2`).
- **Disable SMBv1** and legacy protocols; the lab exposes only SMB2/3.

## Harden service discovery

- AD DNS is *supposed* to answer SRV queries. The control is network-level: only
  domain members should reach the DC's DNS. An internal resolver forwarding
  `_ldap._tcp` queries from guest VLANs is a finding.
- Do not leak the domain name in unauthenticated error pages or TLS certificates
  on internet-facing hosts.

## Detection coverage

- Enable LDAP diagnostic logging and alert on anonymous binds (2889).
- Enable SMB audit and alert on `ANONYMOUS LOGON` type 3 sessions.
- Feed firewall and DNS logs to the SIEM so reconnaissance from a single source
  is visible before the exploitation labs start.

## Verify

After applying the Samba settings above, re-run
`bash labs/01-recon-and-enumeration/solve.sh`:

- the null-session step should now record a rejection,
- the anonymous read step should record `DENIED`,
- the port scan still shows the DC services (they must remain reachable for
  domain members), which is expected.

The lab solver records both outcomes; a "rejected" result is a successful
hardening check, not a lab failure.
