# Sentinel AI v3 — False Positive Policy

Status: implemented (Phase 5), exercised by `tests/test_false_positive.py`.

## Principles

1. **Explanation, not suppression.** The false-positive stage enumerates
   plausible alternative explanations for each candidate and records which
   ones the evidence rules out. It never changes a finding's state by itself.
2. **One failed verification is never a rejection.** A candidate that does not
   reproduce once becomes INCONCLUSIVE and is preserved for review or a later
   re-test. Only a `contradicted` verdict from independent verification — with
   recorded evidence — produces REJECTED.
3. **Nothing important is silently discarded.** Rejected candidates keep their
   full original evidence, the contradicting observations, and the explanation.
   Reports show rejected items in a separate section, not hidden.
4. **AI never decides.** False-positive analysis is deterministic. The AI layer
   may narrate the analysis but cannot reject, suppress or confirm anything.

## What counts as a false positive (per category)

| Candidate | Alternative explanation | Ruled out when |
|---|---|---|
| Reflected XSS | Reflection is inert/encoded, not executable | Context parsing shows executable injection (or shows inert-only → rejection) |
| Reflected XSS | CSP/browser mitigations block execution | **Never** ruled out automatically — exploitability stays `potential` |
| SQL error | Generic error handler / input filter reacts to quotes | Quote-balancing or arithmetic comparison provides a second signal |
| SQL error | Signature is static content or reflected input | Baseline comparison shows signature absent without payload |
| SSTI | Number is static or client-side; input merely reflected | Two fresh random-operand expressions evaluated server-side |
| CORS | Origin allowlist, not arbitrary reflection | Second random origin also reflected (allowlist → rejection) |
| CORS | Endpoint serves only public data | **Never** ruled out automatically — no credentials are sent |
| CVE match | Version spoofable / unrelated asset; vendor backport | **Never** ruled out automatically — manual advisory review required |
| Exposure | Soft-200 custom error page | Signature matcher reproduces on cache-busted request |

## Rejection paths (all evidence-backed)

- XSS marker lands only in inert/encoded contexts on both fresh probes.
- SQL error signature present in the baseline without any payload, or the
  signature word is part of the reflected input itself.
- SSTI expected product already present in the baseline (static content).
- CORS second arbitrary origin not reflected (allowlist behavior).

Each rejection records: the verdict, the method, the explanation, references
to the specific observations, and a timestamp — in `verification_history` and
as a derived evidence item.

## Non-rejection outcomes

- `not_confirmed`: reproduced but criteria unmet → stays SUSPECTED, alternatives
  factor scored 0, note explains what remains plausible.
- `not_reproduced` / `inconclusive`: → INCONCLUSIVE, preserved.
- `blocked`: → UNABLE_TO_VERIFY with the blocking reason in `coverage_note`;
  no false-positive conclusion is drawn at all.
- `not_applicable` (version/intel, unknown categories): stays SUSPECTED with
  manual-review alternatives listed.

## Rescan interaction (Phase 9)

A finding disappearing from a later scan is **not** treated as proof of a fix.
RESOLVED in rescan comparison requires the verification criteria for that
category to be re-run and satisfied (e.g. reflection now encoded, signature no
longer triggerable, CORS no longer reflects arbitrary origins).