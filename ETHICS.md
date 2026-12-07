# Ethics, scope and safe use

This repository exists to **teach detection** by demonstrating attack technique
in a disposable lab that belongs to whoever runs it. Read this before you run
anything in it.

## What the lab is

* A **Samba 4 Active Directory domain controller** built from `lab/Dockerfile`
  and thrown away at the end of the run.
* Every account, group, service principal name, ACL edge and password in the
  lab is created by `lab/provision.py`. None of them are real.
* Hostnames use `.lab.local` and every port is published on `127.0.0.1`.
* The only network peer the tooling talks to is that container.

## What is authorised here

Running the tooling in this repository is authorised **only** against:

1. the lab DC started by `lab/docker-compose.yml`, or
2. a system you own or hold **written permission** to test, within the scope of
   that permission.

That is the entire authorisation. Nothing in this repository grants you
permission to touch anyone else's systems.

## What is not authorised

* Scanning, enumerating, spraying, roasting, resetting, dumping or ticketing
  against any system you do not own or have written permission to test.
* Using these scripts against a production domain, a customer environment, or
  an employer's network without a signed engagement that names the technique.
* Re-using lab credentials. `Passw0rd!2026` and friends exist in a container
  that is deleted; they are not secrets and they are not safe defaults.
* Publishing captured hashes, tickets or password material from a real
  environment. Everything in `labs/*/evidence/` must come from this lab.

## Legal reality

Unauthorised access to a computer system is a criminal offence in most
jurisdictions - for example the Computer Misuse Act 1990 (UK), 18 U.S.C. § 1030
(US), and the equivalent provisions in the EU, Australia, Canada and elsewhere.
"Curiosity", "it was exposed" and "I did not change anything" are not defences.
Password spraying alone can end an employment and a career.

## Handling of evidence

This repository is deliberately built so that evidence is **safe to publish**:

* only text output is committed - no `.ccache`, `.kirbi`, `.pfx` or binary
  ticket material (see `.gitignore`),
* the CI job writes evidence back to the repository only after every check
  passed, so the published artefacts are reproducible, not hand-edited,
* `tests/test_evidence.py` re-hashes each file and refuses binaries or anything
  resembling a live credential.

If you fork this and point it at a real domain, **you** own the consequences.
The maintainers will not help with, and explicitly disown, any use outside the
two cases above.

## Reporting a problem in this repository

If a lab step could be trivially repurposed to damage a third party, open an
issue describing the concern without exploit detail. Detection content and
guardrails are welcome contributions.
