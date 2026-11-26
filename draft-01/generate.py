#!/usr/bin/env python3
"""Regenerate the signed vectors for draft-hulea-wimse-agent-mandate-01.

Every output byte is a function of this file, the test keys in ../keys/chei.json
as published by the draft author for -00, and a Validation Profile.

BLOCKED: the draft author has said he will publish the -01 Validation Profile
together with -01. As of 1 November 2026 it is not published. Until it is,
this script derives a provisional profile from the published -00 profile,
changed only where -01 changes the profile format, and writes it to
profile-provisional/. Every expected result cites that provisional digest.
None of the expected results is final until the published profile replaces it:
put the published file at profile/profil.json, set PUBLISHED_PROFILE_DIGEST,
and run this script again.

Ed25519 signing is deterministic, JSON is written with a fixed member order and
fixed whitespace, and all times are fixed epoch values.

Usage: python generate.py [output_dir]   (default: the directory of this file)
"""

import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DRAFT = "draft-hulea-wimse-agent-mandate-01"
HERE = os.path.dirname(os.path.abspath(__file__))
KEYS_FILE = os.path.join(HERE, "..", "keys", "chei.json")
# The -00 profile, as published by the draft author on 27 October 2026.
PROFILE_00_FILE = os.path.join(HERE, "..", "profile", "profil.json")
PROFILE_00_DIGEST = "ucNBmXOcdTPn2RcRLMmgQBCdfDRnF3r_KofHgRIbFsc"
# The -01 profile, once published by the draft author. Not published yet.
PUBLISHED_PROFILE_FILE = os.path.join(HERE, "profile", "profil.json")
PUBLISHED_PROFILE_DIGEST = None
KEY_NAMES = ["as-1", "mi-1", "op-1", "ai-treasury-1", "ai-reconcile-1", "sl-1"]

# Identifiers from Appendix A.
TF = "https://tf.example/finance"
REGISTER = "https://register.example"
MANDATE_ISSUER = "https://mandates.treasury.example"
TREASURY = "spiffe://treasury.example/agents/payments-7"
RECONCILE = "spiffe://treasury.example/agents/reconcile-2"
RP = "https://bank.example"
PROFILE_URI = "https://bank.example/profiles/agents/3"
ANCHORS_URI = "https://bank.example/anchors/7"  # Appendix A of -01
PRINCIPAL = {"id": "J40/0000/2020", "scheme": "urn:example:reg"}
DELEGATOR = {"id": "p-41f9", "scheme": "urn:example:pairwise"}
# Not named in Appendix A; chosen for these vectors (see README).
OPERATOR = "https://treasury.example"

T_APPENDIX_A = 1792972800  # Appendix A Validation Result time
POP_NONCE = "vector-nonce-0001"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compact(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pretty(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha256_b64u(data: bytes) -> str:
    return b64u(hashlib.sha256(data).digest())


# ---------------------------------------------------------------- keys


def public_jwk(x: bytes) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(x)}


def thumbprint(jwk: dict) -> str:
    # RFC 7638 with RFC 8037 required members for OKP: crv, kty, x.
    canon = compact({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})
    return sha256_b64u(canon)


def _b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_keys():
    published = json.load(open(KEYS_FILE, encoding="utf-8"))
    keys = {}
    for name in KEY_NAMES:
        entry = published[name]
        jwk = entry["jwk"]
        priv = Ed25519PrivateKey.from_private_bytes(_b64u_dec(jwk["d"]))
        x = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        pub = public_jwk(x)
        if (jwk["kid"] != name or jwk["kty"] != "OKP" or jwk["crv"] != "Ed25519"
                or jwk["x"] != pub["x"] or thumbprint(pub) != entry["jkt"]):
            raise SystemExit(f"published key {name} is inconsistent")
        keys[name] = {"priv": priv, "x": x, "pub": pub}
    return keys


KEYS = load_keys()

# An extra test key for the authority-source cases that need a signer no Trust
# Anchor Set lists. It is not part of the published key set: it is derived from a
# fixed label, so anyone can regenerate it. Test use only.
UNTRUSTED_SEED = hashlib.sha256(b"wimse-agent-mandate-vectors untrusted authority source").digest()
_u = Ed25519PrivateKey.from_private_bytes(UNTRUSTED_SEED)
_ux = _u.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
KEYS["x-untrusted-1"] = {"priv": _u, "x": _ux, "pub": public_jwk(_ux)}
OTHER_REGISTER = "https://other-register.example"


def jkt(name: str) -> str:
    return thumbprint(KEYS[name]["pub"])


def sign(header: dict, payload: dict, key_name: str) -> str:
    signing_input = b64u(compact(header)) + "." + b64u(compact(payload))
    sig = KEYS[key_name]["priv"].sign(signing_input.encode("ascii"))
    return signing_input + "." + b64u(sig)


def ref(jws: str, **hints) -> dict:
    r = {"dig": sha256_b64u(jws.encode("ascii"))}
    r.update(hints)
    return r


# ---------------------------------------------------------------- profile

def canonical(obj) -> bytes:
    # The format of the published -00 profile: sorted member names, no
    # whitespace, no trailing newline.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def provisional_profile() -> bytes:
    """The -00 profile changed only where the -01 profile format changes.

    -01 Section 8: iss is added; max_lifetime becomes max_validity keyed by
    typ; max_period becomes its own framework member; self_schemes is added.
    Every limit keeps its -00 value. self_schemes is empty because no case has
    a root whose delegator equals its principal.
    """
    raw = open(PROFILE_00_FILE, "rb").read()
    if sha256_b64u(raw) != PROFILE_00_DIGEST:
        raise SystemExit("-00 profil.json does not match its published digest")
    p = json.loads(raw)
    p["iss"] = RP
    for fw in p["frameworks"].values():
        ml = fw.pop("max_lifetime")
        fw["max_validity"] = {
            "mandate+jwt": ml["mandate"],
            "authority+jwt": ml["authority"],
            "authority+sd-jwt": ml["authority"],
            "wit+jwt": ml["wit"],
            "eat+jwt": ml["attestation_result"],
            "agent-exposure+jwt": ml["exposure_statement"],
        }
        fw["max_period"] = ml["max_period"]
        fw["self_schemes"] = []
    return canonical(p)


if PUBLISHED_PROFILE_DIGEST is not None:
    PROFILE_BYTES = open(PUBLISHED_PROFILE_FILE, "rb").read()
    if sha256_b64u(PROFILE_BYTES) != PUBLISHED_PROFILE_DIGEST:
        raise SystemExit("profil.json does not match its published digest")
    PROFILE_DIR = "profile"
    PROFILE_STATUS = "published by the draft author"
else:
    PROFILE_BYTES = provisional_profile()
    PROFILE_DIR = "profile-provisional"
    PROFILE_STATUS = ("PROVISIONAL: derived from the -00 profile; the -01 profile is not "
                      "published yet, so this digest and every expected result citing it will change")
PROFILE = json.loads(PROFILE_BYTES)
if PROFILE.get("uri") != PROFILE_URI:
    raise SystemExit("profil.json names a different URI")

# Trust Anchor Set in the -01 format (Section 9.1). The draft author has not
# published one; this set is written for these vectors.
TRUST_ANCHORS = [
    {"role": "mandate_issuer", "iss": [MANDATE_ISSUER], "keys": ["mi-1"], "frameworks": [TF]},
    {"role": "authority_source", "iss": [REGISTER], "keys": ["as-1"], "frameworks": [TF]},
    {"role": "operator", "iss": [OPERATOR], "keys": ["op-1"], "frameworks": [TF]},
]


def anchors_bytes() -> bytes:
    anchors = []
    for a in TRUST_ANCHORS:
        a2 = dict(a)
        a2["keys"] = [dict(KEYS[n]["pub"], kid=n) for n in a["keys"]]
        anchors.append(a2)
    return canonical({"anchors": anchors})


ANCHORS_BYTES = anchors_bytes()

# ---------------------------------------------------------------- Appendix A story


def authority_payload(exp=1824336000, delegator=None, iss=None, max_amount="100000.00",
                      cumulative=False, status=False):
    p = {
        "iss": iss or REGISTER,
        "jti": "aa-5c1e",
        "iat": 1792800000,
        "exp": exp,
        "principal": dict(PRINCIPAL),
        "delegator": dict(delegator or DELEGATOR),
        "powers": [{
            "type": "payment_initiation",
            "constraints": [
                {"pred": "eq", "ptr": "/instructedAmount/currency", "value": "EUR"},
                {"pred": "max", "ptr": "/instructedAmount/amount", "value": max_amount},
            ],
        }],
        "max_depth": 1,
        "tf": TF,
    }
    if cumulative:
        # A cumulative limit on the delegator's own authority: Section 5 says
        # powers MUST NOT contain stateful constraints.
        p["powers"][0]["constraints"].append(
            {"pred": "sum_max", "ptr": "/instructedAmount/amount", "value": "50000.00",
             "period": 2592000, "budget": "monthly-out"})
    if status:
        p["status"] = {"status_list": {"idx": 412, "uri": "https://register.example/status/3"}}
    return p


def root_payload(aa_jws, root_max="20000.00", max_depth=1, jti="ma-90b2", aa_iss=None):
    p = {
        "iss": MANDATE_ISSUER,
        "sub": TREASURY,
        "jti": jti,
        "iat": 1792886400,
        "nbf": 1792886400,
        "exp": 1795478400,
        "cnf": {"jkt": jkt("ai-treasury-1")},
        "principal": dict(PRINCIPAL),
        "delegator": dict(DELEGATOR),
        "authority": [ref(aa_jws, iss=aa_iss or REGISTER)],
        "perms": [{
            "type": "payment_initiation",
            "actions": ["initiate"],
            "locations": ["https://bank.example/payments"],
            "constraints": [
                {"pred": "eq", "ptr": "/instructedAmount/currency", "value": "EUR"},
                {"pred": "max", "ptr": "/instructedAmount/amount", "value": root_max},
                {"pred": "in", "ptr": "/creditorAccount/iban",
                 "value": ["RO49AAAA1B31007593840000", "DE89370400440532013000"]},
                {"pred": "sum_max", "ptr": "/instructedAmount/amount",
                 "value": "50000.00", "period": 2592000, "budget": "monthly-out"},
                {"pred": "cosign_above", "ptr": "/instructedAmount/amount", "value": "10000.00"},
            ],
        }],
        "max_depth": max_depth,
        "aud": [RP],
        "tf": TF,
        "loa": "substantial",
    }
    if root_max is None:
        # No per-payment max: the root limits amounts only through sum_max.
        p["perms"][0]["constraints"] = [
            c for c in p["perms"][0]["constraints"] if c["pred"] != "max"]
    return p


def sub_payload(root_jws, iban="DE89370400440532013000"):
    return {
        "iss": TREASURY,
        "sub": RECONCILE,
        "jti": "ma-17c4",
        "iat": 1792890000,
        "nbf": 1792890000,
        "exp": 1792976400,
        "cnf": {"jkt": jkt("ai-reconcile-1")},
        "principal": dict(PRINCIPAL),
        "delegator": {"id": TREASURY, "scheme": "urn:example:workload"},
        "parent": ref(root_jws),
        "perms": [{
            "type": "payment_initiation",
            "actions": ["initiate"],
            "locations": ["https://bank.example/payments"],
            "constraints": [
                {"pred": "eq", "ptr": "/instructedAmount/currency", "value": "EUR"},
                {"pred": "max", "ptr": "/instructedAmount/amount", "value": "5000.00"},
                {"pred": "eq", "ptr": "/creditorAccount/iban", "value": iban},
                {"pred": "sum_max", "ptr": "/instructedAmount/amount",
                 "value": "20000.00", "period": 2592000, "budget": "monthly-out"},
                {"pred": "cosign_above", "ptr": "/instructedAmount/amount", "value": "5000.00"},
            ],
        }],
        "aud": [RP],
        "tf": TF,
    }


def wit_payload():
    jwk = dict(KEYS["ai-reconcile-1"]["pub"])
    jwk["alg"] = "EdDSA"
    return {
        "iss": OPERATOR,
        "sub": RECONCILE,
        "jti": "wit-reconcile-2-0001",
        "iat": 1792969200,
        "exp": 1792976400,
        "cnf": {"jwk": jwk},
    }


def request(iban="DE89370400440532013000"):
    return [{
        "type": "payment_initiation",
        "actions": ["initiate"],
        "locations": ["https://bank.example/payments"],
        "instructedAmount": {"currency": "EUR", "amount": "4000.00"},
        "creditorAccount": {"iban": iban},
    }]

# Case 06: a creditor account outside the root's "in" list.
OTHER_IBAN = "GB33BUKB20201555555555"
# Case 08: a delegator other than the root's.
OTHER_DELEGATOR = {"id": "p-77a3", "scheme": "urn:example:pairwise"}


def hdr(typ, kid=None, jwk=None):
    h = {"typ": typ, "alg": "EdDSA"}
    if kid is not None:
        h["kid"] = kid
    if jwk is not None:
        h["jwk"] = jwk
    return h


def second_authority_payload():
    """Case 04: a second Authority Assertion the root references but the
    presentation leaves out. Only its digest reaches the root. It differs from
    the first only in jti; the draft does not say what it contains."""
    p = authority_payload()
    p["jti"] = "aa-7d20"
    return p


def build_case(variant):
    """variant: baseline | root_broader | aa_not_presented | aa_expired | second_aa_not_presented
    | parent_not_presented | leaf_payee_outside_root | root_no_subdelegation | aa_other_delegator
    | root_no_authority | root_empty_authority | aa_digest_mismatch | aa_untrusted_issuer
    | aa_wrong_role_key | root_sum_max_only | aa_cumulative | aa_status_unavailable"""
    aa_exp = 1792886400 if variant == "aa_expired" else 1824336000
    aa_kw = {"exp": aa_exp,
             "delegator": OTHER_DELEGATOR if variant == "aa_other_delegator" else None}
    aa_key, aa_kid = "as-1", "as-1"
    if variant == "aa_untrusted_issuer":
        aa_kw["iss"] = OTHER_REGISTER
        aa_key, aa_kid = "x-untrusted-1", "x-1"
    if variant == "aa_wrong_role_key":
        aa_key, aa_kid = "mi-1", "mi-1"
    if variant == "aa_cumulative":
        aa_kw["cumulative"] = True
    if variant == "aa_status_unavailable":
        aa_kw["status"] = True
    aa_p = authority_payload(**aa_kw)
    aa = sign(hdr("authority+jwt", kid=aa_kid), aa_p, aa_key)
    aa2 = aa2_p = None
    # aa_other: an Authority Assertion that is presented but not referenced.
    aa_other = aa_other_p = None
    if variant == "aa_digest_mismatch":
        # Same iss and jti as the referenced assertion, signed by the trusted
        # source, but different bytes: powers allow 150000.00, not 100000.00.
        aa_other_p = authority_payload(max_amount="150000.00")
        aa_other = sign(hdr("authority+jwt", kid="as-1"), aa_other_p, "as-1")
    root_max = {"root_broader": "200000.00", "root_sum_max_only": None}.get(variant, "20000.00")
    root_depth = 0 if variant == "root_no_subdelegation" else 1
    root_p = root_payload(aa, root_max=root_max, max_depth=root_depth, aa_iss=aa_p["iss"])
    if variant == "root_no_authority":
        del root_p["authority"]
    if variant == "root_empty_authority":
        root_p["authority"] = []
    if variant == "second_aa_not_presented":
        aa2_p = second_authority_payload()
        aa2 = sign(hdr("authority+jwt", kid="as-1"), aa2_p, "as-1")
        root_p["authority"].append(ref(aa2, iss=REGISTER))
    root = sign(hdr("mandate+jwt", kid="mi-1"), root_p, "mi-1")
    # Case 05: the leaf's parent is a root that is never presented. It has the
    # baseline claims except jti, so its digest differs from the presented root.
    parent = parent_p = None
    if variant == "parent_not_presented":
        parent_p = root_payload(aa, jti="ma-4e61")
        parent = sign(hdr("mandate+jwt", kid="mi-1"), parent_p, "mi-1")
    iban = OTHER_IBAN if variant == "leaf_payee_outside_root" else "DE89370400440532013000"
    sub_p = sub_payload(parent or root, iban=iban)
    sub = sign(hdr("mandate+jwt", jwk=dict(KEYS["ai-treasury-1"]["pub"])), sub_p, "ai-treasury-1")
    wit_p = wit_payload()
    wit = sign(hdr("wit+jwt", kid="op-1"), wit_p, "op-1")
    if variant in ("aa_not_presented", "aa_digest_mismatch"):
        evidence = [root] + ([aa_other] if aa_other else [])
        aa_role = "not_presented"
    elif variant in ("root_no_authority", "root_empty_authority"):
        evidence = [root, aa]
        aa_role = "unreferenced"
    else:
        evidence = [root, aa]
        aa_role = "presented"
    return {
        "aa": aa, "aa_p": aa_p, "aa2": aa2, "aa2_p": aa2_p,
        "aa_other": aa_other, "aa_other_p": aa_other_p,
        "root": root, "sub": sub, "wit": wit,
        "root_p": root_p, "sub_p": sub_p, "wit_p": wit_p,
        "parent": parent, "parent_p": parent_p,
        "evidence": evidence, "ad_bytes": compact(request(iban)),
        "aa_presented": aa_role == "presented",
        "aa_role": aa_role,
    }


# ---------------------------------------------------------------- expected results
# Errors and diagnostics are declared per case from Sections 9.3, 9.4 and 9.6
# of -01, and from the matching row of Appendix B. Claims, chain and
# alternatives are assembled from the artifacts.

def dref(jws):
    # Section 9.6: an Artifact Reference in a result has exactly dig.
    return {"dig": sha256_b64u(jws.encode("ascii"))}


CASES = [
    {
        "dir": "00-baseline",
        "variant": "baseline",
        "title": "Valid baseline: Appendix A signed",
        "change": "None. This is the Appendix A story signed with the published keys.",
        "appendix_b": "Appendix A example (no single Appendix B row): valid",
        "outcome": "valid",
        "authority": "established",
        "errors": lambda c: [],
        "diagnostics": lambda c: [],
        "aa_supports": True,
    },
    {
        "dir": "01-root-broader-than-powers",
        "variant": "root_broader",
        "title": "Root perms broader than the referenced assertion's powers",
        "change": "Root mandate max on /instructedAmount/amount is 200000.00 instead of 20000.00. "
                  "The Authority Assertion powers allow at most 100000.00.",
        "appendix_b": "invalid, authority_insufficient; alternatives empty",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_insufficient", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "02-authority-not-presented",
        "variant": "aa_not_presented",
        "title": "Root references one Authority Assertion that is not presented",
        "change": "The Authority Assertion is left out of mandate_evidence. "
                  "The root still references it, and delegator differs from principal.",
        "appendix_b": "invalid, authority_missing; authority_not_presented diagnostic",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_missing", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [{"code": "authority_not_presented", "artifact": dref(c["aa"])}],
        "aa_supports": False,
    },
    {
        "dir": "03-authority-expired",
        "variant": "aa_expired",
        "title": "Root references one Authority Assertion that is past its exp",
        "change": "Authority Assertion exp is 1792886400 instead of 1824336000, "
                  "so at T it is past exp + max_clock_skew.",
        "appendix_b": "invalid; expired, authority_insufficient",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [
            {"code": "authority_insufficient", "artifact": dref(c["root"])},
            {"code": "expired", "artifact": dref(c["aa"])},
        ],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "04-second-authority-not-presented",
        "variant": "second_aa_not_presented",
        "title": "Root references two Authority Assertions, one established and one not presented",
        "change": "The root authority array gains a second reference, to an Authority Assertion "
                  "that differs from the first only in jti (aa-7d20). The presentation carries "
                  "only the first.",
        "appendix_b": "valid; authority_not_presented diagnostic",
        "outcome": "valid",
        "authority": "established",
        "errors": lambda c: [],
        "diagnostics": lambda c: [{"code": "authority_not_presented", "artifact": dref(c["aa2"])}],
        "aa_supports": True,
    },
    # Cases 05 to 08: presentations that a receiver checking only the leaf, its
    # WIT and the PoP binding would accept, and that full-chain validation
    # rejects. Each writes check-coverage.json (see README).
    {
        "dir": "05-parent-not-presented",
        "variant": "parent_not_presented",
        "title": "Leaf parent reference matches no presented mandate",
        "change": "The sub-delegated mandate's parent references a root (jti ma-4e61) that is not "
                  "presented. mandate_evidence carries the baseline root and Authority Assertion, "
                  "whose digests do not match the reference.",
        "appendix_b": "Chain without a reachable root: invalid, chain_broken; authority is not_evaluated",
        "outcome": "invalid",
        "authority": "not_evaluated",
        "errors": lambda c: [{"code": "chain_broken", "artifact": dref(c["sub"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
        "root_reached": False,
        "defect": "chain_broken",
    },
    {
        "dir": "06-leaf-payee-outside-root",
        "variant": "leaf_payee_outside_root",
        "title": "Leaf permits a creditor account the root does not list",
        "change": "The sub-delegated mandate's eq constraint on /creditorAccount/iban is "
                  "GB33BUKB20201555555555, which is not in the root's in list. The request pays "
                  "that account.",
        "appendix_b": "No matching row (the not_attenuated row adds a constraint on an unadmitted "
                      "member); expected per Sections 4.7 and 9.3 step 8: invalid, not_attenuated",
        "outcome": "invalid",
        "authority": "established",
        "errors": lambda c: [{"code": "not_attenuated", "artifact": dref(c["sub"])}],
        "diagnostics": lambda c: [],
        "aa_supports": True,
        "defect": "not_attenuated",
    },
    {
        "dir": "07-root-forbids-subdelegation",
        "variant": "root_no_subdelegation",
        "title": "Root max_depth 0, leaf sub-delegated anyway",
        "change": "The root mandate's max_depth is 0 instead of 1. The sub-delegated mandate is "
                  "unchanged (max_depth absent, default 0).",
        "appendix_b": "No matching row; expected per Sections 4.8 and 9.3 step 8: invalid, depth_exceeded",
        "outcome": "invalid",
        "authority": "established",
        "errors": lambda c: [{"code": "depth_exceeded", "artifact": dref(c["sub"])}],
        "diagnostics": lambda c: [],
        "aa_supports": True,
        "defect": "depth_exceeded",
    },
    {
        "dir": "08-authority-other-delegator",
        "variant": "aa_other_delegator",
        "title": "Authority Assertion names a different delegator than the root",
        "change": "The Authority Assertion's delegator is p-77a3 instead of p-41f9. The root "
                  "references it and it is presented.",
        "appendix_b": "No matching row; expected per Section 9.4: invalid, authority_mismatch; "
                      "authority is refuted",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_mismatch", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
        "defect": "authority_mismatch",
    },
    # Cases 09 to 16: the authority check (Sections 5, 9.3 steps 2 and 4, 9.4)
    # on presentations whose root is otherwise valid. No case here is a
    # leaf-only demonstration, so none writes check-coverage.json.
    {
        "dir": "09-root-no-authority-claim",
        "variant": "root_no_authority",
        "title": "Root has no authority claim although delegator differs from principal",
        "change": "The root mandate has no authority member. A matching Authority Assertion "
                  "(the baseline one) is presented in mandate_evidence but nothing references it.",
        "appendix_b": "No matching row; expected per Section 4.1 (authority REQUIRED when delegator "
                      "differs from principal) and 9.3 step 2: invalid, malformed on the root; "
                      "authority is not_evaluated (9.3, end)",
        "outcome": "invalid",
        "authority": "not_evaluated",
        "errors": lambda c: [{"code": "malformed", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
        "claims": "wit_only",
    },
    {
        "dir": "10-root-empty-authority-array",
        "variant": "root_empty_authority",
        "title": "Root authority is an empty array",
        "change": "The root mandate has authority [] and the baseline Authority Assertion is "
                  "presented in mandate_evidence but not referenced.",
        "appendix_b": "No matching row. Section 4.1 does not say that authority must be non-empty, "
                      "so on a literal reading the root passes step 2 and 9.4 gives authority_missing "
                      "(no referenced assertion was presented). See README, open point 11.",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_missing", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "11-authority-digest-mismatch",
        "variant": "aa_digest_mismatch",
        "title": "Presented Authority Assertion does not match the digest the root references",
        "change": "The root references the baseline Authority Assertion by digest. The presentation "
                  "carries a different Authority Assertion with the same iss and jti, signed by the "
                  "trusted source, whose powers allow 150000.00. The referenced one is left out.",
        "appendix_b": "No matching row; expected per Sections 4.3 (hints play no part in matching) "
                      "and 9.2: the presented assertion is ignored, so invalid, authority_missing, "
                      "with authority_not_presented for the reference",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_missing", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [{"code": "authority_not_presented", "artifact": dref(c["aa"])}],
        "aa_supports": False,
    },
    {
        "dir": "12-authority-issuer-not-trusted",
        "variant": "aa_untrusted_issuer",
        "title": "Authority Assertion issued by a source no Trust Anchor Set lists",
        "change": "The Authority Assertion's iss is https://other-register.example and it is signed "
                  "with a key that appears in no anchor. The root references it by digest and it is "
                  "presented. Its content is the baseline's.",
        "appendix_b": "No matching row; expected per Sections 9.1 and 9.3 step 4: signature_invalid "
                      "on the assertion; it does not support the root, so authority_insufficient "
                      "on the root",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [
            {"code": "authority_insufficient", "artifact": dref(c["root"])},
            {"code": "signature_invalid", "artifact": dref(c["aa"])},
        ],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "13-authority-signed-with-other-role-key",
        "variant": "aa_wrong_role_key",
        "title": "Authority Assertion signed with a key the set lists only for another role",
        "change": "The Authority Assertion keeps iss https://register.example but is signed with "
                  "the mandate issuer's key (kid mi-1).",
        "appendix_b": "No matching row; expected per Section 9.1: role_mismatch on the assertion; "
                      "authority_insufficient on the root",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [
            {"code": "authority_insufficient", "artifact": dref(c["root"])},
            {"code": "role_mismatch", "artifact": dref(c["aa"])},
        ],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "14-root-limits-amount-only-by-sum-max",
        "variant": "root_sum_max_only",
        "title": "Root has a monthly sum_max but no per-payment max the assertion requires",
        "change": "The root mandate drops its max constraint on /instructedAmount/amount and keeps "
                  "sum_max 50000.00 per 2592000 s. The Authority Assertion powers carry max "
                  "100000.00 on the same pointer.",
        "appendix_b": "No matching row; expected per Section 4.7 rule 6 (every constraint in the "
                      "parent needs a same-pointer constraint at least as strict in the child, and "
                      "Table 2 has no rule that sum_max satisfies max): invalid, authority_insufficient",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [{"code": "authority_insufficient", "artifact": dref(c["root"])}],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "15-authority-powers-cumulative-limit",
        "variant": "aa_cumulative",
        "title": "Authority Assertion states a monthly limit in powers",
        "change": "The Authority Assertion powers add sum_max 50000.00 per 2592000 s to the baseline "
                  "constraints. The root is the baseline root.",
        "appendix_b": "No matching row; expected per Section 5 (powers MUST NOT contain stateful "
                      "constraints) and 9.3 step 2: malformed on the assertion; it does not support "
                      "the root, so authority_insufficient on the root",
        "outcome": "invalid",
        "authority": "refuted",
        "errors": lambda c: [
            {"code": "authority_insufficient", "artifact": dref(c["root"])},
            {"code": "malformed", "artifact": dref(c["aa"])},
        ],
        "diagnostics": lambda c: [],
        "aa_supports": False,
    },
    {
        "dir": "16-authority-status-unavailable",
        "variant": "aa_status_unavailable",
        "title": "Authority Assertion carries a status reference and no Status List Token is presented",
        "change": "The Authority Assertion adds a status claim. No Status List Token is input.",
        "appendix_b": "Section 9.4: supported_status_unresolved; the outcome is indeterminate, not "
                      "valid and not invalid; alternatives are not emptied (Section 9.6 empties "
                      "them only for invalid)",
        "outcome": "indeterminate",
        "authority": "supported_status_unresolved",
        "errors": lambda c: [{"code": "status_unavailable", "artifact": dref(c["aa"])}],
        "diagnostics": lambda c: [],
        "aa_supports": True,
    },
]

STEP_NAMES = {
    1: "Chain and context", 2: "Structure", 3: "Profile conformance", 4: "Signatures and keys",
    5: "Framework compatibility", 6: "Time", 7: "Status", 8: "Links", 9: "Authority",
    10: "Binding", 11: "Audience", 12: "Action match", 13: "Optional evidence",
}

# What a leaf-only receiver does. Non-normative: -01 defines no such receiver.
# It is the receiver that check.py --leaf-only models.
LEAF_ONLY_STEPS = {
    1: ("not run", "parent references are not followed; no root is looked for"),
    2: ("partly performed", "leaf mandate and WIT only"),
    3: ("partly performed", "leaf mandate and WIT only, under the leaf's tf"),
    4: ("partly performed", "leaf signature verified with the key in its own jwk header; that "
                            "key's thumbprint is not compared with a parent cnf.jkt; WIT verified "
                            "under an operator anchor for the leaf's tf; no ancestor or Authority "
                            "Assertion verified"),
    5: ("not run", "no root, so no framework context to compare with"),
    6: ("partly performed", "leaf mandate and WIT only"),
    7: ("not run", "no artifact carries status in these cases"),
    8: ("not run", "needs the parent"),
    9: ("not run", "needs the root and its Authority Assertions"),
    10: ("performed", "PoP outcome and WIT match against the leaf (Section 6.1)"),
    11: ("partly performed", "leaf aud only"),
    12: ("performed", "against the leaf's perms"),
    13: ("not run", "no optional evidence in these cases"),
}


def full_chain_steps(case):
    """Which steps of Section 9.3 full-chain validation performs for this case."""
    root = case.get("root_reached", True)
    no_root = "skipped: no root is reached (Section 9.3 step 1)"
    out = {
        1: ("performed", "chain_broken recorded on the leaf" if not root else "root reached"),
        2: ("performed", "leaf and WIT" if not root else "every required artifact"),
        3: ("performed", "") if root else ("skipped", no_root),
        4: ("performed", "") if root else ("skipped", no_root),
        5: ("performed", "") if root else ("skipped", no_root),
        6: ("performed", "leaf and WIT" if not root else "every required artifact"),
        7: ("skipped", "premise absent: no artifact carries status") if root else ("skipped", no_root),
        8: ("performed", "") if root else ("skipped", "premise absent: the leaf's parent was not recovered"),
        9: ("performed", "") if root else ("skipped", "authority not_evaluated: no root is reached"),
        10: ("performed", ""),
        11: ("performed", ""),
        12: ("performed", ""),
        13: ("skipped", "premise absent: no optional evidence"),
    }
    return out


def steps_json(steps):
    out = []
    for n in sorted(steps):
        status, detail = steps[n]
        e = {"step": n, "name": STEP_NAMES[n], "status": status}
        if detail:
            e["detail"] = detail
        out.append(e)
    return out


def coverage(case, c):
    exp = expected_result_codes(case, c)
    return {
        "note": "Non-normative. -01 defines no member of the Validation Result that lists the "
                "steps performed or skipped; this file records them for these vectors only. "
                "The status words are this file's own, except skipped, not_evaluated and the "
                "codes, which are the draft's.",
        "full_chain": {
            "outcome": case["outcome"],
            "authority": case["authority"],
            "errors": exp,
            "steps": steps_json(full_chain_steps(case)),
        },
        "leaf_only": {
            "conclusion": "accept",
            "codes": [],
            "steps": steps_json(LEAF_ONLY_STEPS),
            "missed": case["defect"],
        },
    }


def expected_result_codes(case, c):
    return [e["code"] for e in sort_entries(case["errors"](c))]


def claim(name, value, jws, role):
    return {"claim": name, "value": value, "artifact": dref(jws), "role": role}


def sort_entries(lst):
    # Section 9.6: by code, then artifact.dig, then perm; absent members first.
    return sorted(lst, key=lambda e: (e["code"],
                                      (0, "") if "artifact" not in e else (1, e["artifact"]["dig"]),
                                      (0, 0) if "perm" not in e else (1, e["perm"])))


def expected_result(case, c, profile_ref, anchors_ref):
    if not case.get("root_reached", True):
        # Section 9.3 step 1: no root reached, so steps 3 to 5 and 7 are
        # skipped. Step 4 was not performed for any artifact, so Section 9.6
        # admits no claims. chain lists the recovered mandates, highest
        # recovered ancestor first: only the leaf. tf is null (see README).
        return {
            "outcome": case["outcome"],
            "profile": profile_ref,
            "anchors": anchors_ref,
            "time": T_APPENDIX_A,
            "tf": None,
            "chain": [dref(c["sub"])],
            "errors": sort_entries(case["errors"](c)),
            "diagnostics": sort_entries(case["diagnostics"](c)),
            "authority": case["authority"],
            "claims": [],
            "alternatives": [],
            "evidence": [],
            "rejected": [],
            "status_evidence": [],
        }
    claims = []
    # Role names: mandate_issuer for the root. Table 3 calls the issuer of a
    # sub-delegated mandate the delegating agent instance but defines no token
    # for it; agent_instance is kept from the -00 vectors (see README).
    mandate_claims = ((c["root"], c["root_p"], "mandate_issuer"),
                      (c["sub"], c["sub_p"], "agent_instance"))
    if case.get("claims") == "wit_only":
        # The root failed step 2, so step 4 was not performed for it, and the
        # claims of the sub-delegated mandate need every mandate above it
        # authenticated (Section 9.6).
        mandate_claims = ()
    for jws, p, role in mandate_claims:
        for name in ("iss", "sub", "principal", "delegator", "perms", "loa"):
            if name in p:
                claims.append(claim(name, p[name], jws, role))
    if case["aa_supports"]:
        for name in ("iss", "principal", "delegator", "powers", "max_depth", "iat", "exp", "loa"):
            if name in c["aa_p"]:
                claims.append(claim(name, c["aa_p"][name], c["aa"], "authority_source"))
    for name in ("iss", "sub"):
        claims.append(claim(name, c["wit_p"][name], c["wit"], "operator"))

    alternatives = []
    if case["outcome"] != "invalid":
        alternatives = [{
            "perm": 0,
            "obligations": [{
                "type": "sum_max", "constraint": 3, "root": dref(c["root"]),
                "budget": "monthly-out", "period": 2592000,
                "value": "20000.00", "amount": "4000.00",
            }],
        }]
    return {
        "outcome": case["outcome"],
        "profile": profile_ref,
        "anchors": anchors_ref,
        "time": T_APPENDIX_A,
        "tf": TF,
        "chain": [dref(c["root"]), dref(c["sub"])],
        "errors": sort_entries(case["errors"](c)),
        "diagnostics": sort_entries(case["diagnostics"](c)),
        "authority": case["authority"],
        "claims": claims,
        "alternatives": alternatives,
        "evidence": [],
        "rejected": [],
        "status_evidence": [],
    }


# ---------------------------------------------------------------- output

def write(path, data: bytes):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main(out):
    profile_ref = {"uri": PROFILE_URI, "dig": sha256_b64u(PROFILE_BYTES)}
    anchors_ref = {"uri": ANCHORS_URI, "dig": sha256_b64u(ANCHORS_BYTES)}
    write(os.path.join(out, PROFILE_DIR, "profil.json"), PROFILE_BYTES)
    write(os.path.join(out, PROFILE_DIR, "profil.digest"), profile_ref["dig"].encode("ascii"))
    write(os.path.join(out, PROFILE_DIR, "profile-ref.json"), pretty(profile_ref))
    write(os.path.join(out, "trust-anchors.json"), ANCHORS_BYTES)
    write(os.path.join(out, "anchors-ref.json"), pretty(anchors_ref))

    for case in CASES:
        c = build_case(case["variant"])
        d = os.path.join(out, "cases", case["dir"])
        aa_file = {"presented": "authority-assertion.jws",
                   "not_presented": "authority-assertion-not-presented.jws",
                   "unreferenced": "authority-assertion-unreferenced.jws"}[c["aa_role"]]
        write(os.path.join(d, aa_file), c["aa"].encode("ascii"))
        if c["aa_other"] is not None:
            write(os.path.join(d, "authority-assertion-presented-digest-mismatch.jws"),
                  c["aa_other"].encode("ascii"))
        if c["aa2"] is not None:
            write(os.path.join(d, "authority-assertion-2-not-presented.jws"), c["aa2"].encode("ascii"))
        if c["parent"] is not None:
            write(os.path.join(d, "parent-mandate-not-presented.jws"), c["parent"].encode("ascii"))
        write(os.path.join(d, "root-mandate.jws"), c["root"].encode("ascii"))
        write(os.path.join(d, "sub-mandate.jws"), c["sub"].encode("ascii"))
        write(os.path.join(d, "wit.jws"), c["wit"].encode("ascii"))
        write(os.path.join(d, "authorization_details.json"), c["ad_bytes"])
        presentation = {
            "subject_token": c["sub"],
            "subject_token_type": "urn:ietf:params:oauth:token-type:agent-mandate",
            "actor_token": c["wit"],
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "authorization_details": c["ad_bytes"].decode("utf-8"),
            "mandate_evidence": c["evidence"],
        }
        write(os.path.join(d, "presentation.json"), pretty(presentation))
        inputs = {
            "case": case["title"],
            "change_from_baseline": case["change"],
            "appendix_b": case["appendix_b"],
            "time": T_APPENDIX_A,
            "rp": RP,
            "profile": profile_ref,
            "profile_status": PROFILE_STATUS,
            "anchors": anchors_ref,
            "pop": {"outcome": "ok", "nonce": POP_NONCE},
            "status_list_tokens": [],
        }
        write(os.path.join(d, "inputs.json"), pretty(inputs))
        decoded = {}
        key = {"presented": "authority_assertion",
               "not_presented": "authority_assertion_not_presented",
               "unreferenced": "authority_assertion_unreferenced"}[c["aa_role"]]
        decoded[key] = {"header": json.loads(_part(c["aa"], 0)), "payload": c["aa_p"]}
        if c["aa_other"] is not None:
            decoded["authority_assertion_presented_digest_mismatch"] = {
                "header": json.loads(_part(c["aa_other"], 0)), "payload": c["aa_other_p"]}
        if c["aa2"] is not None:
            decoded["authority_assertion_2_not_presented"] = {
                "header": json.loads(_part(c["aa2"], 0)), "payload": c["aa2_p"]}
        if c["parent"] is not None:
            decoded["parent_mandate_not_presented"] = {
                "header": json.loads(_part(c["parent"], 0)), "payload": c["parent_p"]}
        decoded.update({
            "root_mandate": {"header": json.loads(_part(c["root"], 0)), "payload": c["root_p"]},
            "sub_mandate": {"header": json.loads(_part(c["sub"], 0)), "payload": c["sub_p"]},
            "wit": {"header": json.loads(_part(c["wit"], 0)), "payload": c["wit_p"]},
        })
        write(os.path.join(d, "decoded.json"), pretty(decoded))
        write(os.path.join(d, "expected-result.json"),
              pretty(expected_result(case, c, profile_ref, anchors_ref)))
        if "defect" in case:
            write(os.path.join(d, "check-coverage.json"), pretty(coverage(case, c)))


def _part(jws, i):
    s = jws.split(".")[i]
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
