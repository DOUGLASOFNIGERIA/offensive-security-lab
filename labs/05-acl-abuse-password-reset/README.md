# Lab 05 - ACL abuse: reset a Tier-0 password through `GenericAll`

**Playbook:** section 6 (privilege escalation), section 7 (lateral movement)
**Target:** `LAB.LOCAL` / `dc01.lab.local` (Samba AD DC built by this repository)
**Starting point:** `LAB\hd.support:Support2026!` - a helpdesk technician recovered
by the seasonal spray in lab 02. No administrator credential is used at any point.

## Objective

Demonstrate the most common real-world AD escalation that is not a Kerberos
attack: a non-privileged group is granted `GenericAll` over a Tier-0 user, and
that right is used to reset the target password and inherit the target's group
membership.

The lab intentionally provisions this on the CEO account:

```text
Helpdesk --GenericAll--> CN=ceo,CN=Users,DC=lab,DC=local   (memberOf: Domain Admins)
```

`GenericAll` on a user object includes the extended right
*User-Force-Change-Password*, which is exactly what an attacker needs.

## Walkthrough

1. **Read the DACL** as `hd.support` with `impacket-dacledit -action read`.
   Reading a security descriptor is normally allowed for authenticated users,
   so no privilege is required to *find* the edge.
2. **Reset** `ceo`'s password with `tools/ad_password_reset.py`, which writes
   `unicodePwd` over LDAPS. The write only succeeds because of the ACE.
3. **Authenticate as `ceo`** and print the resolved identity: `memberOf`
   contains `CN=Domain Admins`, `adminCount=1`.
4. **Negative control:** `bob.user` attempts the same write and is refused with
   `insufficientAccessRights`.
5. **Verify the old password** is rejected, proving the reset took effect.

## Run

```bash
make lab
bash labs/05-acl-abuse-password-reset/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| DACL shows a full-control ACE | `evidence/01-dacl-read.txt` |
| Trustee is `Helpdesk` | the ACE prints the group SID |
| `unicodePwd` write accepted | `resultCode 0` in `02-password-reset.txt` |
| `ceo` is a Domain Admin | `03-tier0-identity.txt` |
| Standard user refused | `04-negative-control.txt` |
| Old password invalid | `05-old-password.txt` |

## Why this matters

ACL edges are invisible to port scans and to most vulnerability scanners, they
survive password rotations, and a single misclick in ADUC is enough to create
one. The escalation is passwordless from the attacker's point of view: no
cracking, no Kerberos abuse, only an LDAP write the directory was configured to
allow.

This is the pivot that makes lab 06 possible: `ceo` is a Domain Admin, and
Domain Admins hold the replication rights needed for DCSync.

## Detection and remediation

- [detection.md](detection.md) - Event ID 4724, the LDAP write, and the
  behavioural signal (a helpdesk principal resetting a Tier-0 account).
- [remediation.md](remediation.md) - ACL review, tiering, and the specific
  `samba-tool dsacl`/ADUC fixes.
