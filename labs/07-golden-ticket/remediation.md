# Remediation - Golden ticket

## Containment

Rotate `krbtgt` **twice**, with the second rotation after the maximum TGT
lifetime (default 10 hours, so wait at least 10-24 hours). One rotation is not
enough: the KDC accepts tickets signed with the previous key during the
overlap window, and an attacker holding the old key can keep minting them.

```powershell
# Windows - use the built-in script, run twice with an interval
.\Reset-KrbtgtPassword.ps1
```

```bash
# Samba lab equivalent
samba-tool user setpassword krbtgt --newpassword='<new-random>' --random-password
```

Then:

- Reset every privileged account and the DC machine account passwords.
- Hunt for other persistence: Silver Tickets (lab 08), `AdminSDHolder` ACEs,
  `DS-Replication` rights granted to non-DC principals, new machine accounts,
  and scheduled tasks on DCs.
- Force re-authentication of all users (revoke refresh tokens / require sign-in)
  so that tickets minted for real users are replaced.

## Structural prevention

- **Protect the `krbtgt` account.** It should never be used interactively, it
  should not be in any group beyond Domain Users, and its password should be
  rotated on a schedule with a documented process.
- **Tier-0 isolation.** Golden tickets require `krbtgt`, which requires Domain
  Admin or DCSync. Break the chain earlier: no Tier-1 principal should be able
  to escalate to Tier-0 (lab 05).
- **Protected Users** for all Tier-0 accounts: no NTLM, no delegation, no
  cached credentials on workstations.
- **Privileged Access Workstations** for administration; never log on to a DC
  from a workstation.
- **Credential Guard / LSA protection** on admin endpoints to make
  credential theft that leads to `krbtgt` harder.

## Detection engineering

Deploy the **4769-without-4768** correlation with a short window (e.g. 10
minutes) per `TargetUserName`/`IpAddress`. Tune out:

- DC-to-DC traffic (source IP is a DC),
- Kerberos service accounts that legitimately request service tickets in bulk,
- scheduled tasks that authenticate with a TGT cached before the window.

Pair it with a honeytoken: a user that exists but never logs on. A 4769 for that
user is a forged ticket by definition.

## Verify the fix

1. Rotate `krbtgt` twice.
2. Re-run `bash labs/07-golden-ticket/solve.sh` with the **old** hash. The
   `getST` step must fail with `KDC_ERR_PREAUTH_FAILED` / `KDC_ERR_TGT_REVOKED`
   / a PAC signature error, and the solver reports a failure. That is the
   expected proof the rotation worked.
3. Rotate again and re-run with the current hash to confirm the lab still works
   (the technique is valid; the key is what changed).
