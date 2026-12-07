# Lab 10 - ADCS ESC1/ESC8 abuse (reference, not executed here)

**Playbook:** section 9 (ADCS / ESC) and section 10 (domain persistence)
**Status:** **REFERENCE** - the technique is documented, not executed in this
repository. Samba has no Certificate Authority.

## Why this lab does not run

Every other lab in this portfolio runs against a real `LAB.LOCAL` domain built
by `lab/Dockerfile`. ADCS is a Windows Server role. Samba 4.x implements the
directory, Kerberos, LDAP and SMB - it does **not** implement:

- a Certification Authority,
- certificate templates,
- Web Enrollment (`/certsrv/`),
- the ICertPassage RPC interface,
- PKINIT certificate logons.

There is therefore no way to demonstrate an ESC on the lab DC without a Windows
host. Rather than fabricate screenshots or invent tool output, this lab is
shipped as a reproducible reference: the conditions, the exact commands, the
expected output, the detection events and the fix. `solve.sh` records that
status in `evidence/_meta.json` (`"status": "reference"`), and the report
renders it as **REFERENCE**, not **PASS**.

## What is covered

| ESC | Condition | Why it leads to Domain Admin |
| --- | --- | --- |
| ESC1 | Enrollee supplies subject + client-auth EKU | request a cert with SAN=administrator |
| ESC2 | Any Purpose / no EKU | use the cert for client auth or as an enrollment agent |
| ESC3 | Enrollment Agent template | request a cert on behalf of an admin |
| ESC4 | Writable template object | turn a safe template into ESC1 |
| ESC5 | Weak PKI object ACLs | publish a rogue CA |
| ESC6 | `EDITF_ATTRIBUTESUBJECTALTNAME2` | add a SAN to any template |
| ESC7 | `ManageCA` / `ManageCertificates` | approve or issue arbitrary requests |
| ESC8 | NTLM relay to HTTP enrollment | relay a DC to get a DC certificate |
| ESC9/10 | Weak certificate mapping | map a controlled cert to an admin |
| ESC11 | NTLM relay to ICertPassage RPC | same as ESC8 without HTTP |
| ESC13 | Issuance policy linked to a group | inherit group privileges |
| ESC15 | EKUwu (CVE-2024-49019) | inject an EKU into a schema-v1 template |

## Reproducing it for real

1. Deploy a disposable Windows Server VM (or an isolated Hyper-V/VMware lab)
   and join it to a test domain.
2. `Install-WindowsFeature ADCS-Cert-Authority -IncludeManagementTools` and
   configure an Enterprise CA.
3. Duplicate the *User* template, enable **Supply in the request**, and grant
   *Domain Users* enroll rights. That is ESC1 by construction.
4. Run the commands in `evidence/03-esc1-poc.txt` with Certipy
   (`pip install certipy-ad`).

**Never do this on a production CA, and never on a domain you do not own.**
The lab DC in this repository is deliberately disposable; a real CA is not.

## Expected result

| Artifact | Content |
| --- | --- |
| `01-scope.txt` | why the lab is a reference |
| `02-esc-taxonomy.txt` | ESC1-ESC15 conditions |
| `03-esc1-poc.txt` | Certipy commands and expected output |
| `04-detection.txt` | 4886/4887/4899 and relay signals |
| `05-remediation.txt` | template, CA and mapping fixes |

## Detection and remediation

- [detection.md](detection.md) - CA events and the relay pattern.
- [remediation.md](remediation.md) - template hardening and ESC closure.
