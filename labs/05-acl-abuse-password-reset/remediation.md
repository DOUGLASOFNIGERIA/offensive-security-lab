# Remediation - ACL abuse

## Fix the configuration

The `Helpdesk -> ceo` ACE exists only because `lab/provision.py` creates it
deliberately. On a real domain:

1. **Find every non-default ACE** on Tier-0 objects (users in Domain Admins,
   Enterprise Admins, Schema Admins, Account Operators, krbtgt, DC machine
   accounts):

   ```powershell
   # Windows, AD module
   Get-ADUser -Filter * -Properties nTSecurityDescriptor |
     Where-Object { $_.nTSecurityDescriptor.Access |
       Where-Object { $_.IdentityReference -notlike "NT AUTHORITY*" -and
                      $_.IdentityReference -notlike "BUILTIN*" } } |
     Select-Object Name, DistinguishedName
   ```

   ```bash
   # Samba lab equivalent
   samba-tool dsacl get --objectdn="CN=ceo,CN=Users,DC=lab,DC=local"
   ```

2. **Remove the grant** (lab):

   ```bash
   samba-tool dsacl delete \
     --objectdn="CN=ceo,CN=Users,DC=lab,DC=local" \
     --sddl="(A;;GA;;;S-1-5-21-...-1104)"
   ```

   Windows equivalent: `dsacls "CN=ceo,CN=Users,DC=lab,DC=local" /R "LAB\Helpdesk"`.

3. **Rebuild the delegation correctly** if helpdesk genuinely needs to reset
   passwords: delegate on an OU that contains only non-privileged users, and
   scope the right to *Reset Password* rather than *Full Control*.
   `GenericAll` also allows `WriteSPN`, `AddKeyCredentialLink`, group
   membership writes and account-control changes - all of which are their own
   escalation paths.

## Structural controls

- **Administrative tiering.** Tier-0 accounts must not be manageable by Tier-1
  identities. Enforce with *AdminSDHolder* and `adminCount=1` on protected
  objects (the lab's `ceo` already has `adminCount=1`, yet the explicit ACE
  still applies - a reminder that AdminSDHolder does not remove existing ACEs
  until it runs).
- **Privileged Access Management.** Put Tier-0 accounts behind a bastion or
  JIT access with approval, so a held helpdesk credential cannot be used to
  reset them even if an ACE is missed.
- **Protected Users.** Add Tier-0 accounts to *Protected Users* to remove
  credential-caching and delegation exposure. This does not stop the ACL write,
  but it limits what the stolen credential can do afterwards.

## Verify

- Re-run `samba-tool dsacl get` and confirm the only ACEs are the defaults.
- Re-run `bash labs/05-acl-abuse-password-reset/solve.sh` after removing the
  ACE: the LDAP write must now return `insufficientAccessRights`, and the
  solver reports a failure. That negative result is the proof the fix works.
- Add a quarterly review of trustee/target tier mismatches to the AD hygiene
  checklist; ACL edges are configuration, not code, so they drift.
