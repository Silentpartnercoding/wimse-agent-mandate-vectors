# Vectors for draft-hulea-wimse-agent-mandate-01

Work in progress. These vectors follow revision
[-01](https://datatracker.ietf.org/doc/html/draft-hulea-wimse-agent-mandate-01)
and cover the four authority rows of Appendix B plus the Appendix A baseline.
The -00 vectors in the parent directory stay unchanged.

## Status: blocked on the -01 Validation Profile

The draft author said on the WIMSE list that the -01 Validation Profile would
be published together with -01. As of 1 November 2026 it has not been
published: the -01 text elides every digest and key as "...", and the -01
announcement carries no profile, keys or link to them.

Until it is published, `generate.py` derives a provisional profile from the
published -00 profile and writes it to `profile-provisional/`. It changes the
-00 profile only where the -01 profile format changes (Section 8): `iss` is
added, `max_lifetime` becomes `max_validity` keyed by typ, `max_period`
becomes its own framework member, and `self_schemes` is added as an empty
array. Every limit keeps its -00 value.

Provisional profile digest: `3FJGQInVq3WXc81cWFSU8UPouAn0Uu3Kfr28wNkajSM`.
It is a placeholder. Every `expected-result.json` cites it, so every expected
result will change once the published profile replaces it. Each
`inputs.json` says so in `profile_status`.

What does not depend on the profile:

- The signed artifacts. Cases 00 to 03 are byte for byte the -00 artifacts,
  because -01 changes none of their claims. Case 04 adds one new root and
  sub-mandate.
- The outcome, errors, diagnostics, authority, claims and alternatives of
  each case.

To finish: put the published profile at `profile/profil.json`, set
`PUBLISHED_PROFILE_DIGEST` in `generate.py`, run `generate.py`, then
`check.py`. If the published profile uses a different URI or different
limits, check the cases again.

## Keys

The six test keys published for -00 (`../keys/chei.json`). The -01 text does
not say they change. If new keys are published with the -01 profile, every
signature and digest here changes.

## Trust Anchor Set

-01 Section 9.1 defines the Trust Anchor Set as a JSON document identified by
URI and digest. No set has been published for the vectors, so
`trust-anchors.json` is written here in the -01 format: an `anchors` array
with `role`, `iss` as an array, `keys` and `frameworks`, for mi-1, as-1 and
op-1. URI `https://bank.example/anchors/7`, as in Appendix A. Digest
`K0hzysdbEi9l8Sv9kD8-NsBq0OKy-KXpCqhOLzAmcqQ` over the file bytes (sorted
member names, no whitespace, no trailing newline). If the draft author
publishes a set, it replaces this one.

## Cases

All cases use T = 1792972800, RP `https://bank.example`, PoP outcome `ok`
with nonce `vector-nonce-0001`.

| Case | Appendix B row | Expected | authority | errors | diagnostics | alternatives |
|---|---|---|---|---|---|---|
| 00-baseline | Appendix A example | valid | established | none | none | perm 0, sum_max Obligation |
| 01-root-broader-than-powers | Root perms broader than the referenced assertion's powers | invalid | refuted | authority_insufficient (root) | none | empty |
| 02-authority-not-presented | Root references one Authority Assertion that is not presented | invalid | refuted | authority_missing (root) | authority_not_presented (the reference) | empty |
| 03-authority-expired | Root references one Authority Assertion that is past its exp | invalid | refuted | authority_insufficient (root), expired (assertion) | none | empty |
| 04-second-authority-not-presented | Root references two Authority Assertions, one established and one not presented | valid | established | none | authority_not_presented (the second reference) | perm 0, sum_max Obligation |

Case 04 adds a second reference to the root's `authority` array. The second
assertion differs from the first only in `jti` (`aa-7d20`) and is left out of
`mandate_evidence`. Its JWS is in
`authority-assertion-2-not-presented.jws` so its digest can be checked. In
case 02 the unpresented assertion is in `authority-assertion-not-presented.jws`
for the same reason. Neither file is a Validator input.

## Changes from the -00 vectors

- Results carry `anchors` (Section 9.6).
- `alternatives` is empty when the outcome is invalid (cases 01 to 03).
- The sum_max Obligation's `root` is an Artifact Reference to the root mandate
  (Section 9.5).
- Supporting Authority Assertion claims add `iat` and `exp`.
- Case 02 adds the authority_not_presented diagnostic (Section 9.4).
- Results compare with numbers by value (Section 9.6).
- `check.py` reads `max_validity` by typ, `max_period`, `self_schemes`, the
  -01 anchor format with its `iss` check, `chain_inconsistent`, and the
  Section 9.4 rule that codes of other referenced assertions become
  diagnostics when authority is established.

## Points still open in -01

1. Sections 9.6 and 11: claim `role` values are listed only for anchor roles.
   Table 3 names the issuer of a sub-delegated mandate the delegating agent
   instance but gives no value for it. These vectors keep `agent_instance`.
2. Section 6.1 and Appendix A: no operator identifier or WIT `jti` is given.
   These vectors keep `https://treasury.example` and `wit-reconcile-2-0001`.
3. Section 9.6: claims of an authenticated Authority Assertion that does not
   support the root are left out (case 01), so the RP cannot see the powers
   that caused authority_insufficient.
4. Appendix B lists case 03 as "expired, authority_insufficient". Section 9.6
   sorts errors by code, so the result lists authority_insufficient first.
5. Appendix B also has a row for two references, one established and one
   expired (valid, expired diagnostic). It is a natural case 05 once the
   profile is published.

## Run

```
python3 -m venv venv
venv/bin/pip install -r ../requirements.txt
venv/bin/python check.py
venv/bin/python -m unittest discover -s tests
```
