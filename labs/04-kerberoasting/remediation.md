# Remediation - Kerberoasting

## Make the key uncrackable

1. **Use gMSA (Group Managed Service Accounts).** A gMSA has a 240-character
   machine-managed password rotated every 30 days. Kerberoasting still returns
   a ticket, but there is nothing to crack. This is the single most effective
   control.
2. **If a gMSA is not possible, set a 25+ character random password** for every
   SPN-bearing account and rotate it. `Summer2026!` must not be a service
   password.
3. **Require AES and disable RC4** for service accounts:

   ```powershell
   Set-ADUser svc_sql -KerberosEncryptionType AES128,AES256
   ```

   This raises the cracking cost and removes the easy RC4 path. It does not
   make a weak password safe.
4. **Remove unnecessary SPNs.** An account with an SPN is roastable. Legacy
   aliases and duplicate SPNs should be cleaned up.
5. **Do not over-privilege service accounts.** `svc_backup` should not be a
   Domain Admin; it should have only the rights the backup product needs.

## Detect the request

Deploy `detection/sigma/kerberoasting_rc4.yml`. Tune the "user-account SPN"
filter so that machine accounts (which legitimately request many service
tickets) do not flood the alert.

## Verify

- Confirm no SPN-bearing account has a password older than the rotation policy:

  ```powershell
  Get-ADUser -Filter { ServicePrincipalName -like "*" } -Properties PasswordLastSet, ServicePrincipalName |
    Select-Object SamAccountName, PasswordLastSet, ServicePrincipalName
  ```

- Re-run `bash labs/04-kerberoasting/solve.sh` after converting the lab service
  accounts to long random passwords. The tickets are still issued (the protocol
  cannot prevent that), but the crack step produces nothing and no cracked
  check is recorded. The evidence then demonstrates the correct residual risk:
  **requestable, but not crackable**.
