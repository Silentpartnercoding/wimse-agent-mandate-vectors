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


def authority_payload(exp=1824336000):
    return {
        "iss": REGISTER,
        "jti": "aa-5c1e",
        "iat": 1792800000,
        "exp": exp,
        "principal": dict(PRINCIPAL),
        "delegator": dict(DELEGATOR),
        "powers": [{
            "type": "payment_initiation",
            "constraints": [
                {"pred": "eq", "ptr": "/instructedAmount/currency", "value": "EUR"},
                {"pred": "max", "ptr": "/instructedAmount/amount", "value": "100000.00"},
            ],
        }],
        "max_depth": 1,
        "tf": TF,
    }


def root_payload(aa_jws, root_max="20000.00"):
    return {
        "iss": MANDATE_ISSUER,
        "sub": TREASURY,
        "jti": "ma-90b2",
        "iat": 1792886400,
        "nbf": 1792886400,
        "exp": 1795478400,
        "cnf": {"jkt": jkt("ai-treasury-1")},
        "principal": dict(PRINCIPAL),
        "delegator": dict(DELEGATOR),
        "authority": [ref(aa_jws, iss=REGISTER)],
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
        "max_depth": 1,
        "aud": [RP],
        "tf": TF,
        "loa": "substantial",
    }


def sub_payload(root_jws):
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
                {"pred": "eq", "ptr": "/creditorAccount/iban", "value": "DE89370400440532013000"},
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


REQUEST = [{
    "type": "payment_initiation",
    "actions": ["initiate"],
    "locations": ["https://bank.example/payments"],
    "instructedAmount": {"currency": "EUR", "amount": "4000.00"},
    "creditorAccount": {"iban": "DE89370400440532013000"},
}]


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
    """variant: baseline | root_broader | aa_not_presented | aa_expired | second_aa_not_presented"""
    aa_exp = 1792886400 if variant == "aa_expired" else 1824336000
    aa_p = authority_payload(exp=aa_exp)
    aa = sign(hdr("authority+jwt", kid="as-1"), aa_p, "as-1")
    aa2 = aa2_p = None
    root_max = "200000.00" if variant == "root_broader" else "20000.00"
    root_p = root_payload(aa, root_max=root_max)
    if variant == "second_aa_not_presented":
        aa2_p = second_authority_payload()
        aa2 = sign(hdr("authority+jwt", kid="as-1"), aa2_p, "as-1")
        root_p["authority"].append(ref(aa2, iss=REGISTER))
    root = sign(hdr("mandate+jwt", kid="mi-1"), root_p, "mi-1")
    sub_p = sub_payload(root)
    sub = sign(hdr("mandate+jwt", jwk=dict(KEYS["ai-treasury-1"]["pub"])), sub_p, "ai-treasury-1")
    wit_p = wit_payload()
    wit = sign(hdr("wit+jwt", kid="op-1"), wit_p, "op-1")
    evidence = [root] if variant == "aa_not_presented" else [root, aa]
    return {
        "aa": aa, "aa_p": aa_p, "aa2": aa2, "aa2_p": aa2_p,
        "root": root, "sub": sub, "wit": wit,
        "root_p": root_p, "sub_p": sub_p, "wit_p": wit_p,
        "evidence": evidence, "ad_bytes": compact(REQUEST),
        "aa_presented": variant != "aa_not_presented",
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
]


def claim(name, value, jws, role):
    return {"claim": name, "value": value, "artifact": dref(jws), "role": role}


def sort_entries(lst):
    # Section 9.6: by code, then artifact.dig, then perm; absent members first.
    return sorted(lst, key=lambda e: (e["code"],
                                      (0, "") if "artifact" not in e else (1, e["artifact"]["dig"]),
                                      (0, 0) if "perm" not in e else (1, e["perm"])))


def expected_result(case, c, profile_ref, anchors_ref):
    claims = []
    # Role names: mandate_issuer for the root. Table 3 calls the issuer of a
    # sub-delegated mandate the delegating agent instance but defines no token
    # for it; agent_instance is kept from the -00 vectors (see README).
    for jws, p, role in ((c["root"], c["root_p"], "mandate_issuer"),
                         (c["sub"], c["sub_p"], "agent_instance")):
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
        if c["aa_presented"]:
            write(os.path.join(d, "authority-assertion.jws"), c["aa"].encode("ascii"))
        else:
            write(os.path.join(d, "authority-assertion-not-presented.jws"), c["aa"].encode("ascii"))
        if c["aa2"] is not None:
            write(os.path.join(d, "authority-assertion-2-not-presented.jws"), c["aa2"].encode("ascii"))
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
        key = "authority_assertion" if c["aa_presented"] else "authority_assertion_not_presented"
        decoded[key] = {"header": json.loads(_part(c["aa"], 0)), "payload": c["aa_p"]}
        if c["aa2"] is not None:
            decoded["authority_assertion_2_not_presented"] = {
                "header": json.loads(_part(c["aa2"], 0)), "payload": c["aa2_p"]}
        decoded.update({
            "root_mandate": {"header": json.loads(_part(c["root"], 0)), "payload": c["root_p"]},
            "sub_mandate": {"header": json.loads(_part(c["sub"], 0)), "payload": c["sub_p"]},
            "wit": {"header": json.loads(_part(c["wit"], 0)), "payload": c["wit_p"]},
        })
        write(os.path.join(d, "decoded.json"), pretty(decoded))
        write(os.path.join(d, "expected-result.json"),
              pretty(expected_result(case, c, profile_ref, anchors_ref)))


def _part(jws, i):
    s = jws.split(".")[i]
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__)))
