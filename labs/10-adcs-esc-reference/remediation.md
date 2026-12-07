# Remediation - ADCS abuse

> Reference lab. These steps apply to a Windows Enterprise CA.

## Template hardening

1. **Remove `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`** from every template with a
   client-authentication EKU. If a template truly needs it, restrict enrollment
   to a privileged group and require CA manager approval.
2. **Remove Any Purpose / no-EKU templates**, or scope enrollment to Tier-0.
3. **Scope enrollment rights.** `Domain Users` should not be able to enroll in
   any template that can authenticate a user or computer.
4. **Require manager approval** for templates that can issue client-auth
   certificates.
5. **Fix template ACLs (ESC4).** Only CA administrators should have Write,
   WriteDacl or WriteOwner on `CN=Certificate Templates,CN=Public Key
   Services,...`.

```powershell
# Find templates with enrollee-supplied subject
Certutil -Template | Select-String -Pattern "Supply"
# Inspect a template's ACL
(Get-Acl "AD:CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local").Access
```

## CA hardening

- Remove `EDITF_ATTRIBUTESUBJECTALTNAME2`:

  ```cmd
  certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
  net stop certsvc && net start certsvc
  ```

- Disable Web Enrollment and the Certificate Enrollment Service if unused. If
  they are required: enable Extended Protection for Authentication (EPA),
  disable NTLM, require TLS, and never expose them to the internet.
- Audit `ManageCA` and `ManageCertificates` role assignments (ESC7). These are
  Tier-0 rights: a holder can issue a certificate for any account.
- Patch and monitor ESC15 / CVE-2024-49019; review schema-v1 templates that
  allow Application Policies.

## Certificate mapping

- Set `StrongCertificateBindingEnforcement = 2` on all DCs and apply the
  KB5014754 strong-mapping updates (ESC9/ESC10).
- Remove write access to `userPrincipalName`, `altSecurityIdentities` and
  `sAMAccountName` from non-Tier-0 principals for privileged accounts.

## Treat the CA as Tier 0

A CA that can issue a client-auth certificate for a Domain Admin **is** a Domain
Admin. Apply the same controls as a DC:

- dedicated Tier-0 administration and PAWs,
- no internet exposure,
- backups encrypted and access-controlled,
- CA private key in an HSM where possible,
- monitoring for every issued certificate.

## Verify

- Re-run `certipy find -vulnerable` against the hardened CA: no ESC findings.
- Request a certificate as a standard user with `-upn administrator@lab.local`:
  the CA must reject or require approval.
- Confirm the SIEM raises 4887 alerts for privileged SAN requests, and that a
  legitimate user certificate does not alert.
