---
limba: en
---

# Test keys, Validation Profile and Trust Anchor Set for the Appendix B vectors

For draft-hulea-wimse-agent-mandate-01. First published on request of J S He on the WIMSE list, so
that signed vectors for the authority cases cite one set of keys and one profile. Republished for
-01: the keys are unchanged, the profile follows Section 8 of -01, and the Trust Anchor Set, which
-01 defines as a document, is new.

**These keys are test keys. They are public on purpose, private parts included. Never use them for
anything else.**

## Files

- `chei.json`: one Ed25519 key per role, as a private JWK with `kid`, plus its RFC 7638
  thumbprint (`jkt`) over the members RFC 8037 requires: `crv`, `kty`, `x`.
- `profil.json`: the Validation Profile instance.
- `ancore.json`: the Trust Anchor Set instance, as defined in Section 9.1 of -01.
- `profil.digest` and `ancore.digest`: the base64url SHA-256 digest of the exact bytes of
  `profil.json` and `ancore.json`, without padding, followed by a newline that is not part of
  the digest.

## Keys

| kid | Role | Used for |
|---|---|---|
| as-1 | authority_source | signs the Authority Assertion |
| mi-1 | mandate_issuer | signs the root mandate |
| op-1 | operator | signs the WITs |
| ai-treasury-1 | agent instance payments-7 | the key in the root's cnf.jkt; signs the sub-delegated mandate |
| ai-reconcile-1 | agent instance reconcile-2 | the key in the leaf's cnf.jkt and the WIT's cnf.jwk; signs the request |
| sl-1 | status_issuer | signs Status List Tokens, only in cases that use status |

## Profile

- URI: `https://bank.example/profiles/agents/3`, as in Appendix A.
- Digest: `e_75o85Hd_VBKpBo_Zb9H1KfZNYv7B7R7gqJQz6Xbm4`. The -00 profile, with digest
  `ucNBmXOcdTPn2RcRLMmgQBCdfDRnF3r_KofHgRIbFsc`, is superseded.
- `iss`: `https://bank.example`.
- Serialization: sorted member names, no whitespace, UTF-8, no trailing newline. The digest is
  over the file as published; do not reformat it.

One framework, `https://tf.example/finance`, with `algs` EdDSA only, the three party schemes
Appendix A uses, its own URI in `authority_frameworks`, `self_schemes` empty, and
`status_required` empty, so that an authority case cannot fail for a status reason.
`max_validity` is keyed by `typ`: 30 days for `mandate+jwt`, 365 days for `authority+jwt` and
`authority+sd-jwt`, one day for `wit+jwt`, one hour for `eat+jwt`, 300 seconds for
`agent-exposure+jwt`. `max_period` is 30 days. `max_clock_skew` is 60 seconds.

One type, `payment_initiation`, with a JSON Schema 2020-12 that accepts the Appendix A request
and rejects an amount written as a JSON number. Its Type Profile has `schema`, `admitted` and
`meaning`, as Section 8.1 of -01 now names them.

## Trust Anchor Set

- URI: `https://bank.example/anchors/7`, as in Appendix A.
- Digest: `igXyR6Dq_v8vm8Zcr0HgDCl2zqLGkpO7BLSGN_nbInU`.
- Same serialization as the profile.

| Role | `iss` | Key |
|---|---|---|
| mandate_issuer | `https://mandates.treasury.example` | mi-1 |
| authority_source | `https://register.example` | as-1 |
| operator | `https://treasury.example` | op-1 |
| status_issuer | `https://status.treasury.example` | sl-1, `publishes_for` the mandate issuer and the register |

Every anchor is accepted for `https://tf.example/finance` only. The issuers are those of Appendix
A and, for the WIT, the one used by the -00 vectors. There is no `verifier` or
`exposure_observer` anchor, since no authority case presents optional evidence. The sub-delegated
mandate needs no anchor: it verifies with the key in its `jwk` header, bound by the parent's
`cnf.jkt`.
