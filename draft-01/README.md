# Vectors for draft-hulea-wimse-agent-mandate-01

These vectors follow revision
[-01](https://datatracker.ietf.org/doc/html/draft-hulea-wimse-agent-mandate-01)
and cover the five authority rows of Appendix B (cases 01 to 04 and 17)
plus the Appendix A baseline.
Cases 09 to 16 add failure vectors for the authority check.
Cases 05 to 08 add presentations that a receiver checking only the leaf
mandate, its WIT and the PoP binding would accept, and that full-chain
validation rejects.
The -00 vectors in the parent directory stay unchanged.

## Status: published -01 profile and Trust Anchor Set

On 26 November 2026 the draft author published the -01 Validation Profile
(`published/profil.json`) and the Trust Anchor Set (`published/ancore.json`),
with a README (`published/README.md`). The files are stored byte for byte.
`generate.py` checks both against the published digests before it signs, and
checks every anchor key against `../keys/chei.json`.

| Document | URI | Digest (base64url SHA-256 of the file bytes, no padding) |
|---|---|---|
| Validation Profile | `https://bank.example/profiles/agents/3` | `e_75o85Hd_VBKpBo_Zb9H1KfZNYv7B7R7gqJQz6Xbm4` |
| Trust Anchor Set | `https://bank.example/anchors/7` | `igXyR6Dq_v8vm8Zcr0HgDCl2zqLGkpO7BLSGN_nbInU` |

Both digests were recomputed from the files as received and match. The -00
profile digest `ucNBmXOcdTPn2RcRLMmgQBCdfDRnF3r_KofHgRIbFsc` is superseded.

Against the profile derived earlier from -00, the published profile has the
same limits and members; only its bytes differ, so only the profile digest in
each `inputs.json` and `expected-result.json` changes. The published Trust
Anchor Set adds a status_issuer anchor (sl-1, `publishes_for` the mandate
issuer and the register), so its digest changes too. No signed artifact
changes: every `.jws` file is byte for byte what it was.

## Keys

The six test keys published for -00 (`../keys/chei.json`). The draft author
says they are unchanged for -01, and the public part of every anchor key in
the published Trust Anchor Set equals the public part of the key of that
`kid` in `chei.json`.

## Trust Anchor Set

The published set (`trust-anchors.json`, identical to `published/ancore.json`)
has anchors for mi-1 (mandate_issuer, `https://mandates.treasury.example`),
as-1 (authority_source, `https://register.example`), op-1 (operator,
`https://treasury.example`) and sl-1 (status_issuer,
`https://status.treasury.example`), each accepted for
`https://tf.example/finance`.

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
| 05-parent-not-presented | Chain without a reachable root | invalid | not_evaluated | chain_broken (leaf) | none | empty |
| 06-leaf-payee-outside-root | none (see below) | invalid | established | not_attenuated (leaf) | none | empty |
| 07-root-forbids-subdelegation | none | invalid | established | depth_exceeded (leaf) | none | empty |
| 08-authority-other-delegator | none | invalid | refuted | authority_mismatch (root) | none | empty |
| 09-root-no-authority-claim | none (Section 4.1, 9.3 step 2) | invalid | not_evaluated | malformed (root) | none | empty |
| 10-root-empty-authority-array | none (see open point 11) | invalid | refuted | authority_missing (root) | none | empty |
| 11-authority-digest-mismatch | none (Sections 4.3, 9.2) | invalid | refuted | authority_missing (root) | authority_not_presented (the reference) | empty |
| 12-authority-issuer-not-trusted | none (Sections 9.1, 9.3 step 4) | invalid | refuted | authority_insufficient (root), signature_invalid (assertion) | none | empty |
| 13-authority-signed-with-other-role-key | none (Section 9.1) | invalid | refuted | authority_insufficient (root), role_mismatch (assertion) | none | empty |
| 14-root-limits-amount-only-by-sum-max | none (Section 4.7 rule 6) | invalid | refuted | authority_insufficient (root) | none | empty |
| 15-authority-powers-cumulative-limit | none (Section 5, 9.3 step 2) | invalid | refuted | authority_insufficient (root), malformed (assertion) | none | empty |
| 16-authority-status-unavailable | none (Section 9.4) | indeterminate | supported_status_unresolved | status_unavailable (assertion) | none | perm 0, sum_max Obligation |
| 17-second-authority-expired | Root references two Authority Assertions, one established and one expired | valid | established | none | expired (the second assertion) | perm 0, sum_max Obligation |

Case 04 adds a second reference to the root's `authority` array. The second
assertion differs from the first only in `jti` (`aa-7d20`) and is left out of
`mandate_evidence`. Its JWS is in
`authority-assertion-2-not-presented.jws` so its digest can be checked. In
case 02 the unpresented assertion is in `authority-assertion-not-presented.jws`
for the same reason. Neither file is a Validator input.

Case 17 also adds a second reference to the root's `authority` array, and
this time the presentation carries both assertions. The second differs from
the first only in `jti` (`aa-8f31`) and `exp` (1792886400, as in case 03), so
at T it is past `exp` plus `max_clock_skew`. Its JWS is in
`authority-assertion-2.jws` and is a Validator input. Step 6 gives expired on
it and it does not support the root; the first assertion establishes
authority, so Section 9.4 reports expired as a diagnostic and the outcome is
valid. Only the first assertion's claims are in `claims` (Section 9.6). This
is validation at T only; it says nothing about authorization time A
(Section 10.2).

Cases 05 to 08 each change one thing from the baseline and are generated by
`generate.py` in the same way: same keys, same T, same Trust Anchor Set,
same profile.

- 05: the sub-delegated mandate's `parent` is a reference to a root that
  differs from the baseline root only in `jti` (`ma-4e61`) and is not
  presented. Its JWS is in `parent-mandate-not-presented.jws` (not a Validator
  input). `mandate_evidence` still carries the baseline root and Authority
  Assertion; neither is in the chain nor referenced by a root's `authority`,
  so Section 9.2 has them ignored. No root is reached, so by step 1 steps 3
  to 5 and 7 are skipped and authority is not_evaluated. `chain` lists only
  the leaf, `tf` is null and `claims` is empty, since step 4 ran for no
  artifact and claims of a sub-delegated mandate need every ancestor
  verified.
- 06: the sub-delegated mandate's `eq` constraint on `/creditorAccount/iban`
  is `GB33BUKB20201555555555`, which is not in the root's `in` list
  (Section 4.7, Table 2). The request pays EUR 4000.00 to that account, so the
  leaf matches it. Step 8 gives not_attenuated on the leaf.
- 07: the root's `max_depth` is 0. The sub-delegated mandate is unchanged; its
  absent `max_depth` defaults to 0, which is greater than the parent's
  `max_depth` minus 1. Step 8 gives depth_exceeded on the leaf. The Authority
  Assertion still has `max_depth` 1, so the root is within it and authority
  is established.
- 08: the Authority Assertion's `delegator` is `p-77a3`, while the root's is
  `p-41f9`. The assertion is presented and its signature verifies, but it
  does not support the root, so authority is refuted with authority_mismatch
  on the root (Section 9.4). Its claims are left out of `claims`, as in
  case 01.

In cases 06 to 08 every other step passes, so the error listed is the only
one.

Cases 09 to 16 test the authority check (Sections 5, 9.3 and 9.4) with a root
that is otherwise valid. Each changes one thing from the baseline:

- 09: the root has no `authority` member, although its delegator differs from
  its principal. The baseline Authority Assertion is presented but nothing
  references it, so Section 9.2 ignores it. The root fails step 2, so the
  authority check is not evaluated, step 4 is not performed for the root, and
  `claims` holds only the WIT's (Section 9.6).
- 10: the root has `authority: []`, with the same unreferenced assertion
  presented. Nothing in Section 4.1 forbids an empty array, so the root passes
  step 2 and Section 9.4 gives authority_missing.
- 11: the root references the baseline Authority Assertion by digest. The
  presentation carries another assertion with the same `iss` and `jti`, signed
  by the trusted source, whose powers allow 150000.00. Hints play no part in
  matching (Section 4.3), so it is ignored and does not appear in the result.
  The referenced assertion is in `authority-assertion-not-presented.jws`, the
  presented one in `authority-assertion-presented-digest-mismatch.jws`.
- 12: the assertion's `iss` is `https://other-register.example`, signed with a
  key in no anchor. The key is derived in `generate.py` from a fixed label and
  is not one of the published keys. step 4 gives signature_invalid; the
  assertion does not support the root, and its parties match, so the root gets
  authority_insufficient. Both codes stay errors because authority is refuted.
- 13: the assertion keeps `iss` `https://register.example` but is signed with
  the mandate issuer's key. Section 9.1 gives role_mismatch.
- 14: the root drops its `max` on `/instructedAmount/amount` and keeps
  `sum_max` 50000.00 per 2592000 s. The assertion's powers carry `max`
  100000.00 on that pointer. Section 4.7 rule 6 needs a same-pointer
  constraint at least as strict, and Table 2 has no rule under which `sum_max`
  satisfies `max`.
- 15: the assertion's powers add `sum_max` 50000.00 per 2592000 s. Section 5
  says powers MUST NOT contain stateful constraints, so step 2 gives malformed
  for the assertion, which then does not support the root. A monthly limit
  cannot be stated in an Authority Assertion in -01.
- 16: the assertion carries a `status` claim and no Status List Token is
  input. It supports the root, and step 7 gives status_unavailable, which has
  the effect indeterminate, so authority is supported_status_unresolved and
  the outcome is indeterminate. `alternatives` is not empty, because
  Section 9.6 empties it only when the outcome is invalid. Section 10.1 has the
  RP treat indeterminate as a denial unless its policy says otherwise.

`check.py` now skips step 4 for an artifact that failed step 2, as the end of
Section 9.3 says. Before, it verified a malformed root and so listed its
claims. No case before 09 has a malformed mandate.

## Leaf-only receiver (non-normative)

-01 defines one Validator, which follows the chain to the root (Section 9.3).
`check.py` also models a receiver that checks only the leaf mandate, its WIT
and the PoP binding. This receiver is not defined in -01 and its behaviour
here is this repository's choice. It:

- does not follow `parent` and looks for no root (step 1 not run);
- checks structure, profile limits and time for the leaf and the WIT only,
  using the leaf's `tf` as the framework context (steps 2, 3 and 6 in part);
- verifies the leaf's signature with the key in its own `jwk` header without
  comparing that key with a parent's `cnf.jkt`, and verifies the WIT under an
  operator anchor (step 4 in part);
- runs the binding, PoP, audience (leaf `aud` only) and action match checks
  against the leaf (steps 10, 11 and 12);
- does not run steps 5, 7, 8, 9 or 13.

It gives accept or reject and no Validation Result. It accepts all of cases
00 to 08. For cases 05 to 08 full-chain validation gives invalid. `check.py`
prints the leaf-only conclusion for every case.

## Recording which checks ran

-01 has no result member or code for a check that was not run. The one value
that reports a skipped check is `not_evaluated` for `authority` (Sections 9.4
and 9.6). Otherwise a skipped step "records nothing" (Section 9.3), so in a
Validation Result a skipped step looks the same as a performed step that
found no problem. These vectors do not add a term to the result.

Instead, cases 05 to 08 each carry `check-coverage.json`, outside the
Validation Result and outside the draft's formats. For each of the 13 steps
of Section 9.3 it gives:

- `full_chain`: `performed` or `skipped`, with the reason a step was skipped
  (no root reached, or its premise absent), plus the expected outcome,
  authority and error codes;
- `leaf_only`: `performed`, `partly performed` or `not run` for the receiver
  above, its conclusion and codes, and `missed`, the full-chain code it does
  not detect.

The words `performed`, `partly performed` and `not run` are this file's own.
`check.py` computes both traces and compares them with the file. Cases 00 to
04 have no such file, to keep them unchanged.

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
- `check.py` skips step 4 for every artifact when no root is reached or the
  framework context is not accepted (Section 9.3 step 1). It used to verify a
  sub-delegated mandate whose parent was not recovered and record
  key_mismatch on it. No case before 05 reached that path.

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
5. The Appendix B row for two references, one established and one expired
   (valid, expired diagnostic), is case 17.
6. Section 9.6 gives `tf` null "if undetermined", and step 1 calls the
   framework context undetermined only when the root does not parse or has
   no `tf`. It does not say what `tf` is when no root is reached. Case 05
   uses null, since steps 3 to 5 are skipped as for an undetermined context.
7. Step 1 says steps 3 to 5 and 7 are skipped when no root is reached, while
   step 4's text for a sub-delegated mandate assumes its parent was
   recovered. Case 05 records nothing from step 4 for the leaf. A reading
   that verifies the leaf anyway would give no extra code here, since the
   leaf's own signature is valid.
8. Case 06 is a not_attenuated case of a kind Appendix B does not list (a
   child `eq` outside a parent `in`). The Appendix B not_attenuated row is a
   child constraint on a member the parent does not admit.
9. Cases 07 and 08 have no Appendix B row. Their expected results come from
   Sections 4.8, 9.3 step 8 and 9.4.
10. No revoked case yet. The published Trust Anchor Set now has a
    status_issuer anchor, so a revoked mandate or a status_untrusted case
    can be written with Status List Tokens signed by sl-1. They are not here.

11. Section 4.1 does not say whether `authority` may be an empty array in a
    root whose delegator differs from its principal. Case 10 takes the literal
    reading (authority_missing). A reading that makes an empty array malformed
    gives malformed and authority not_evaluated instead; the outcome is
    invalid either way.
12. Section 5 allows no stateful constraint in `powers`, and Appendix A's
    assertion limits one payment to 100000.00. Nothing in an assertion can
    state a monthly limit, so the check does not compare the root's `sum_max`
    with anything (cases 14 and 15).
13. Section 4.7: a root with `sum_max` and no `max` on the same pointer is not
    attenuated with respect to an assertion that has a `max` there (case 14),
    even when the `sum_max` value is below that `max`.
14. Section 9.2: an artifact in `mandate_evidence` that no reference matches is
    ignored and does not appear in the result (case 11), so the RP cannot see
    that a different assertion with the same `iss` and `jti` was presented.
15. Cases 09 to 17 were written from the -01 text by the same author as
    `check.py`, so agreement between the two shows consistency, not
    independent confirmation. Every expected result was also read against the
    -01 text section by section; the sections are in the table below.

## Where each expected result comes from

| Case | Sections of -01 | Reading |
|---|---|---|
| 00 | 9.3, 9.4, 9.5, 9.6 | every step passes; authority established; the leaf's sum_max gives one Obligation; alternatives kept because the outcome is valid |
| 01 | 4.7, 9.4, 9.6 | the assertion has matching parties but the root is not attenuated to its powers, so refuted with authority_insufficient on the root; alternatives empty (invalid) |
| 02 | 9.2, 9.4, 9.6 | no referenced assertion presented, so authority_missing on the root; authority_not_presented diagnostic with the reference as artifact |
| 03 | 9.3 step 6, 9.4 | the assertion fails step 6 (expired), does not support the root; refuted, so expired stays an error next to authority_insufficient |
| 04 | 9.2, 9.4 | one supporting assertion is established; the other reference was not presented; established, valid, authority_not_presented as diagnostic only |
| 05 | 9.3 step 1, 9.6 | parent reference without artifact gives chain_broken on the leaf; no root, so authority not_evaluated and tf null |
| 06 | 4.7, 9.3 step 8 | leaf `eq` outside root `in` gives not_attenuated on the leaf |
| 07 | 4.8, 9.3 step 8 | leaf max_depth 0 against root max_depth 0 gives depth_exceeded on the leaf |
| 08 | 9.4 | assertion delegator differs from the root's, no matching parties, authority_mismatch on the root |
| 09 | 4.1, 9.3 step 2 | root lacks authority although delegator differs from principal: malformed, authority not_evaluated |
| 10 | 4.1, 9.4 | empty authority array: nothing presented, authority_missing (see open point 11) |
| 11 | 4.3, 9.2, 9.4 | an assertion that no reference matches is ignored; the reference is not presented |
| 12 | 9.1, 9.3 step 4, 9.4 | no anchor lists the issuer or holds the key: signature_invalid; refuted, so authority_insufficient on the root |
| 13 | 9.1, 9.4 | key found only under an anchor of another role: role_mismatch |
| 14 | 4.7 rule 6, Table 2, 9.4 | root limits the amount only by sum_max; an assertion with `max` on that pointer is not satisfied by it: authority_insufficient |
| 15 | 5, 9.3 step 2, 9.4 | a monthly sum_max in an assertion's powers: malformed on the assertion, so it does not support the root; authority_insufficient. -01 cannot state a monthly limit in an assertion |
| 16 | 9.3 step 7, 9.4, 9.6, 10.1 | status_unavailable only for the supporting assertion: indeterminate, supported_status_unresolved, no authority error; alternatives not empty because only invalid empties them; an RP following 10.1 denies unless its policy permits indeterminate |
| 17 | 9.2, 9.3 step 6, 9.4, 9.6 | the first assertion supports the root with no step 7 code, so established; the second fails step 6 (expired) and does not support the root; references are alternatives, so its expired is a diagnostic, not an error; valid, alternatives kept; claims only from the supporting assertion |

## Run

```
python3 -m venv venv
venv/bin/pip install -r ../requirements.txt
venv/bin/python check.py
venv/bin/python -m unittest discover -s tests
```
