# Remediation - AS-REP roasting

## Fix the accounts

1. **Re-enable Kerberos pre-authentication** on every account that has it
   disabled. On Windows:

   ```powershell
   Get-ADUser -Filter * -Properties userAccountControl |
     Where-Object { $_.userAccountControl -band 0x400000 } |
     Set-ADAccountControl -DoesNotRequirePreAuth $false
   ```

   On the lab (Samba):

   ```bash
   samba-tool user setpassword asrep.svc --newpassword='<random>' --random-password
   # then clear UF_DONT_REQUIRE_PREAUTH via ldbmodify or ADUC
   ```

2. **Rotate the password** of every account that was roastable. The hash may
   already be cracked; re-enabling pre-auth does not invalidate a captured
   AS-REP.

3. **Convert service accounts to gMSA** where possible. A 240-character
   machine-managed password makes offline cracking infeasible even if the flag
   is accidentally set again.

4. **Audit the flag continuously.** A single `Set-ADAccountControl
   -DoesNotRequirePreAuth $true` - often done to make a legacy app work - is
   enough to recreate the exposure.

## Why this is high severity

An AS-REP is obtainable **without any credentials**. If the account has
privileges (rare but not unheard of for legacy service accounts), the result is
unauthenticated domain compromise. Even an unprivileged account is a foothold
for labs 02, 04 and 05.

## Verify

- Query the directory and confirm no account has the flag:

  ```powershell
  Get-ADUser -Filter * -Properties userAccountControl |
    Where-Object { $_.userAccountControl -band 0x400000 } |
    Select-Object SamAccountName
  ```

- Re-run `bash labs/03-asrep-roasting/solve.sh`. After pre-auth is re-enabled,
  `GetNPUsers` must return `KDC_ERR_PREAUTH_REQUIRED` for `asrep.svc`, no hash
  is written, and the solver reports a failure - the expected proof.
- Keep the Sigma rule `asrep_roasting.yml` deployed as a regression detector.
