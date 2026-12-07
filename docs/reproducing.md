# Reproducing the lab

Everything here is measured, not asserted. This page is how to get the same
numbers.

## Prerequisites

| Requirement | Notes |
| --- | --- |
| Docker Engine 24+ with Compose v2 | `docker compose version` must work |
| Python 3.12 | the client tools are tested on 3.12 |
| ~2 GB disk, ~1 GB RAM for the DC | the container is small; the DC is the cost |
| Linux or WSL2 | the solvers are bash and the DC image is Debian |

Windows users: run the lab inside WSL2 (Docker Desktop with the WSL2 backend);
`make lab` publishes ports on `127.0.0.1` and the solvers expect a Unix shell.

## Local run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

make test            # fast: structure, YAML, syntax, no DC
make lab             # build the image, start the DC, wait for LDAP+Kerberos
make solve           # all ten solvers + sanitise + report
make down            # remove container and volumes
```

Expected wall time: 3-6 minutes for the image build on a cold cache, 2-4
minutes for the ten solvers (offline cracking dominates).

### Useful environment overrides

The solvers read these from `labs/_lib.sh`:

| Variable | Default | Meaning |
| --- | --- | --- |
| `DC_IP` | `127.0.0.1` | address of the DC |
| `DC_HOST` | `dc01.lab.local` | SPN host; must resolve to `DC_IP` |
| `DOMAIN` | `LAB` | NetBIOS domain |
| `REALM` | `LAB.LOCAL` | Kerberos realm |
| `DNS_PORT` | `5353` | host port for the DC's DNS |
| `ADMIN_USER` / `ADMIN_PASS` | `Administrator` / `Passw0rd!2026` | lab admin |

If you run the DC on a remote host, add `dc01.lab.local` to `/etc/hosts`
pointing at it - Kerberos will not fall back to DNS for the SPN.

## What a healthy run looks like

1. `make test` is green before the DC starts.
2. `make lab` ends with `[+] DC is serving the LAB.LOCAL naming context`.
3. Each solver prints a banner, the tool output, and its checks.
4. `finish_lab` prints a block like:

   ```
   ============================================================
   [PASS] lab 06 - DCSync
   ============================================================
   ```

5. `make solve` exits 0 and `reports/summary.json` shows ten labs.

## Interpreting a failure

| Symptom | Likely cause |
| --- | --- |
| `No LDAP service on 127.0.0.1:389` | the DC is not up; run `make lab`, check `make logs` |
| Kerberos errors but LDAP works | `dc01.lab.local` does not resolve to `DC_IP` |
| `KDC_ERR_C_PRINCIPAL_UNKNOWN` | an earlier lab did not run; lab 05 changes `ceo`'s password |
| hashcat exits non-zero | no OpenCL device; hashes stay as offline material |
| lab 08 fails to list SYSVOL | the DC rejected the PAC - see the honesty note in the README |
| evidence committed but status `fail` | a check genuinely failed; read `checks.tsv` |

Labs 05 -> 06 -> 07/08 -> 09 share state. Running them out of order (or alone)
will produce cascading failures; `labs/run-all.sh` runs them in order for that
reason.

## CI behaviour

`.github/workflows/lab.yml`:

* runs on `push`, `pull_request` and `workflow_dispatch` to `main`,
* installs nmap, dnsutils, ldap-utils, smbclient, hashcat + `pocl-opencl-icd`,
* builds the DC with `docker compose up -d --build`,
* runs offline tests, then `labs/run-all.sh`,
* uploads `labs/*/evidence` and `reports` as an artifact **always**,
* commits evidence back to `main` with `[skip ci]` **only** when every step
  succeeded, so a red run never overwrites the last good evidence.

## Tear-down and cleanliness

`make down` removes the container and volumes. Nothing from the lab persists on
the host except `labs/*/evidence/` and `reports/`, both of which are text.

`make clean` removes the generated evidence and reports; the lab
documentation, solvers and detection rules are unaffected.
