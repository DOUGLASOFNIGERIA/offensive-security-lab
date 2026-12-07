# Lab 07 - Golden ticket: forging a TGT with the `krbtgt` key

**Playbook:** section 5 (credential access), section 8 (persistence)
**Target:** `LAB.LOCAL` / `dc01.lab.local`
**Starting point:** the `krbtgt` NT hash and domain SID from lab 06

## Objective

A golden ticket is a TGT that was never issued by the KDC. Whoever holds the
`krbtgt` key can mint one for any user, with any group membership, valid for as
long as they choose. Because a TGT is the root of every Kerberos logon in the
domain, a golden ticket is domain-wide persistence: it survives password
changes to every account except `krbtgt`, and it leaves no logon event on the
DC at the moment it is created.

The lab forges a TGT for `Administrator` (RID 500) with Domain Admin, Enterprise
Admin and Schema Admin group memberships, then proves the real KDC trusts it by
requesting a service ticket for `HOST/dc01.lab.local` and using that ticket to
enumerate SYSVOL.

## Walkthrough

1. **Forge offline** with `impacket-ticketer`:

   ```bash
   ticketer -nthash <krbtgt-nt> \
     -domain-sid S-1-5-21-... \
     -domain LAB.LOCAL \
     -user-id 500 \
     -groups 512,513,518,519,520 \
     -duration 87600 \
     Administrator
   ```

   The default `-duration` is 87600 hours (10 years). That is convenient for an
   attacker and a useful detection indicator: no real TGT is issued for ten
   years.

2. **Inspect** the cache with `tools/parse_ccache.py`: the server principal is
   `krbtgt/LAB.LOCAL@LAB.LOCAL`, the client is `Administrator@LAB.LOCAL`, and
   the ticket lifetime is 87600 hours.

3. **Ask the KDC for a service ticket** with `getST -k` using the forged TGT.
   The KDC verifies the TGT's PAC with the real `krbtgt` key - which is why the
   forged ticket works - and returns a legitimate service ticket. The KDC never
   checks that it issued the TGT itself.

4. **Use the service ticket** with `smbclient -k -no-pass` to list shares and
   enumerate SYSVOL. No password is supplied at any point.

## Run

```bash
make lab
bash labs/07-golden-ticket/solve.sh
```

## Expected result

| Check | Evidence |
| --- | --- |
| Cache written from the hash alone | `01-forge.txt` |
| Forged TGT present (`krbtgt/LAB.LOCAL`) | `02-forged-tgt.txt` |
| KDC issues a `cifs` ticket for it | `04-service-ticket.txt` |
| SYSVOL enumerated without a password | `05-smb-access.txt` |

## What the evidence shows

`05-smb-access.txt` is the impact statement: an SMB session authenticated as
`Administrator` that was created from a hash, with no password, no ticket from
the KDC for that identity, and no interactive logon. The ticket is valid for a
decade by default.

## Limits of the lab demonstration

- The forged TGT is used immediately; a real attacker would keep it and use it
  after incident response resets user passwords (but not `krbtgt`).
- Samba validates the PAC signature with the real `krbtgt` key, which the lab
  holds. Against a production DC the same technique works for the same reason.
- The `AES` variant (`ticketer -aesKey`) is equally valid; the lab uses the NT
  hash because DCSync returns it directly.

## Detection and remediation

- [detection.md](detection.md) - why golden tickets are quiet, and the
  indicators that remain (ticket lifetime, missing 4768, account mismatch).
- [remediation.md](remediation.md) - double `krbtgt` rotation, tiering, and
  detection engineering.
