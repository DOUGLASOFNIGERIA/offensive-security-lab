# Lab 09 - Ticket forensics: KDC-issued vs forged tickets

**Playbook:** section 8 (persistence), section 11 (detection)
**Target:** `LAB.LOCAL`
**Starting point:** the caches produced by labs 07 and 08, plus a fresh
legitimate TGT

## Objective

Labs 07 and 08 show how to forge tickets. This lab answers the defender's
question: **given a ticket cache, how do you tell whether the KDC issued it?**

Three caches are collected and compared:

1. **Legitimate** - `getTGT` as `ceo`, issued by the KDC in response to a
   password logon.
2. **Golden** - forged offline with the `krbtgt` hash (lab 07).
3. **Silver** - forged offline with the DC machine hash (lab 08).

`tools/parse_ccache.py` extracts only structure (principal, SPN, lifetime,
encryption type) and never the key material. The comparison then applies three
indicators:

| Indicator | Legitimate | Golden | Silver |
| --- | --- | --- | --- |
| Contains a TGT | yes | yes | **no** |
| Max lifetime | ~10 h | **87600 h** | **87600 h** |
| Server scope | whole domain | whole domain | **one service** |
| Encryption type | AES | RC4 (hash-forged) | RC4 (hash-forged) |

## Walkthrough

1. Request a legitimate TGT from the KDC as `ceo`.
2. Parse the legitimate cache, the lab 07 cache and the lab 08 cache.
3. Render a comparison table and a JSON indicator set.
4. Run a small triage routine over the three caches and record a verdict:
   the two forged caches are flagged, the KDC-issued one is accepted.

## Run

```bash
make lab
bash labs/07-golden-ticket/solve.sh
bash labs/08-silver-ticket/solve.sh
bash labs/09-ticket-analysis-detection/solve.sh
```

(`bash labs/run-all.sh` runs them in the correct order.)

## Expected result

| Check | Evidence |
| --- | --- |
| Legitimate TGT within policy | `04-comparison.md` |
| Golden ticket lifetime anomalous | `04-comparison.md` |
| Silver ticket scoped to one service | `04-comparison.md` |
| Triage separates forged from issued | `05-verdict.txt` |

## The honest limitation

Structure-based triage is a teaching tool, not a production detector. An
attacker who sets `-duration 10` and requests a realistic TGT with a valid
machine key can produce a cache that looks structurally normal. The durable
detection is **behavioural**: correlate 4768/4769, look for tickets used on
hosts the identity never logs on to, and compare PAC group membership with AD.

That is why this lab also ships Sigma rules for the event-level view
(`detection/sigma/`) and why the README for labs 07 and 08 records what the DC
does and does not log.

## Evidence handling

Ticket caches (`*.ccache`) are binary and are excluded by `.gitignore`. Only the
text extracts and the JSON indicators are committed. This keeps the repository
readable and avoids shipping reusable ticket material - the lab is about the
method, not about handing out live credentials.
