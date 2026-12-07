# Remediation - Silver ticket

## Containment

- **Rotate the compromised service account's password** (here: reset the DC
  machine account password, `Reset-ComputerMachinePassword` on Windows, or
  `samba-tool user setpassword 'DC01$'` on Samba). Every silver ticket signed
  with the old key stops working immediately - this is the one rotation that
  does invalidate a silver ticket.
- **Rotate every service account whose hash could have been exposed**: any
  account in the DCSync scope, any Kerberoastable account, and any account
  whose password is stored in a reachable LSA secret.
- **Reissue service tickets** by restarting the affected services after
  rotation, so long-lived caches are dropped.

## Structural prevention

- **Group Managed Service Accounts (gMSA)** for services: 240-character
  machine-managed passwords rotated automatically, and no human knows the hash.
  This makes Kerberoasting and silver tickets impractical.
- **Service isolation.** Do not run file services and the KDC on the same host
  where avoidable. A silver ticket for `cifs/DC01` should not also be a path to
  `ldap/DC01` and `krbtgt`.
- **Least privilege for service accounts.** A service account with Domain Admin
  (like the lab's `ceo` chain) turns one silver ticket into domain compromise.
- **Protected Users** for service accounts that support it (careful: gMSA and
  Protected Users have compatibility constraints).
- **Credential hygiene.** The machine account exists in NTDS; the only way an
  attacker gets it is DCSync, LSA secrets, or a backup. Rotate `krbtgt` (lab 07)
  and restrict DCSync rights (lab 06) to keep the machine hash out of reach.

## Verify

1. Rotate the `DC01$` password.
2. Re-run `bash labs/08-silver-ticket/solve.sh` with the old hash. The SMB step
   must fail with `KRB_AP_ERR_MODIFIED` / `STATUS_LOGON_FAILURE`, and the solver
   reports a failure.
3. Re-run lab 06 to obtain the new machine hash, then re-run lab 08: the
   technique works again. This demonstrates that the control is key rotation,
   not detection.
