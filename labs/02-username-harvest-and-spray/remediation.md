# Remediation - Username harvesting and password spray

## Make the spray unprofitable

1. **Banned-password lists.** Block seasons, company name, months, `Password1`,
   `Welcome1` and their leetspeak variants. Windows: Azure AD Password
   Protection or a custom banned list; Samba: `pam_pwquality`/`check_password_quality`.
   `Spring2026!` must not be a valid password.
2. **Length over complexity.** Require 14+ characters (NIST SP 800-63B) rather
   than composition rules; length defeats seasonal patterns.
3. **Lockout that is actually enforced.** The lab uses 5/15 minutes. If the
   threshold is 50, a spray is free. Pair lockout with a helpdesk unlock process
   so users are not locked out by an attacker indefinitely.
4. **MFA on every interactive logon**, especially VPN, OWA, and helpdesk tools.
   A correct password is then not enough.
5. **Helpdesk account hygiene.** `hd.support` in the lab is a named account with
   a shared-style password. Real helpdesk teams should use individual named
   accounts, a PAM vault, and JIT elevation - never a shared credential with
   standing access.

## Reduce the enumeration signal

- **Do not leak account existence.** Windows always returns
  `KDC_ERR_C_PRINCIPAL_UNKNOWN` for unknown accounts, which is the oracle. You
  cannot remove it without breaking Kerberos; detect it instead.
- **Honeytoken accounts.** Add accounts that exist but never authenticate (e.g.
  `svc_helpdesk_legacy`). Any attempt against them is an attacker.
- **Disable unused accounts** so they cannot be sprayed, and remove stale SPNs
  (lab 04).

## Detect and respond

- Alert on **successful authentication after a spray burst**, not just failures.
- Alert on any authentication attempt against honeytoken accounts.
- If a spray succeeds: reset the account, revoke sessions/tokens, review what
  the account can reach (labs 05-08), and check for a second stage.

## Verify

Re-run `bash labs/02-username-harvest-and-spray/solve.sh` after changing the
lab passwords in `lab/provision.py` to long random values. The spray must find
nothing, and the solver reports a failure - the expected proof that the control
works. The enumeration checks will still pass: username enumeration is a
protocol property, which is why detection is the control there.
