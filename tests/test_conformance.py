"""The shared vectors: the same fingerprints, signatures and admission decisions
as every other heals probe."""

from __future__ import annotations

import base64
import json
from datetime import datetime
from pathlib import Path

import pytest

from heals import _admission as adm
from heals import fingerprint
from heals._pb import probe_pb2 as pb

VECTORS = json.loads((Path(__file__).parent / "testdata" / "vectors.json").read_text())
KEYS = {
    k["key_id"]: adm.Key(algorithm=k["algorithm"], public=bytes.fromhex(k["public_key_hex"]))
    for k in VECTORS["keys"]
}


def envelope(case: dict) -> pb.SignedEnvelope:
    env = pb.SignedEnvelope()
    env.ParseFromString(base64.b64decode(case["envelope_b64"]))
    return env


@pytest.mark.parametrize("f", VECTORS["fingerprints"], ids=lambda f: f["fingerprint"])
def test_fingerprints(f: dict) -> None:
    assert fingerprint(f["patient"], f["kind"], f["source"], f["subject"]) == f["fingerprint"]


@pytest.mark.parametrize("case", VECTORS["admission"], ids=lambda c: c["name"])
def test_signatures(case: dict) -> None:
    valid = adm.verify(envelope(case), KEYS, adm.ALGORITHMS) is not None
    assert valid == case["signature_valid"]


def test_every_algorithm_is_exercised() -> None:
    seen = {
        envelope(c).algorithm
        for c in VECTORS["admission"]
        if adm.verify(envelope(c), KEYS, adm.ALGORITHMS)
    }
    assert seen == {"ml-dsa-87", "ecdsa-p384-sha384", "ed25519"}


@pytest.mark.parametrize("case", VECTORS["admission"], ids=lambda c: c["name"])
def test_admission_order(case: dict) -> None:
    cx = case["context"]

    def validate(_step: pb.TreatmentStep) -> None:
        if not cx["valid_params"]:
            raise ValueError("invalid")

    ctx = adm.Context(
        keys=KEYS,
        patient=cx["patient"],
        now=datetime.fromisoformat(cx["now"]),
        seen_nonce=lambda n: n.hex() in cx["seen_nonces_hex"],
        registered=lambda r: r in cx["registered"],
        kill_switch=cx["kill_switch"],
        within_limits=lambda _s: cx["within_limits"],
        validate=validate,
        allowed_algorithms=tuple(cx["allowed_algorithms"]),
        store_started_at=datetime.fromisoformat(cx["store_started_at"]),
        session_id=cx["session_id"],
    )
    step, reason = adm.admit(envelope(case), ctx)
    assert (reason.value if reason else "ok") == case["expect"]
    assert adm.spends_nonce(step, reason) == case["spends_nonce"]


def test_order_matches_the_protocol() -> None:
    assert [r.value for r in adm.Reason] == VECTORS["admission_order"]


def test_key_files(tmp_path: Path) -> None:
    good = tmp_path / "k.json"
    good.write_text(json.dumps({"key_id": "k", "algorithm": "ml-dsa-87", "public": "AAEC"}))
    assert adm.read_pinned([good]) == {"k": adm.Key("ml-dsa-87", b"\x00\x01\x02")}
    for body in (
        {"key_id": "k", "algorithm": "rot13", "public": "AAEC"},
        {"key_id": "k", "algorithm": "ml-dsa-87", "public": "!!"},
        {"key_id": "", "algorithm": "ml-dsa-87", "public": "AAEC"},
    ):
        bad = tmp_path / "bad.json"
        bad.write_text(json.dumps(body))
        with pytest.raises(ValueError, match=r"bad\.json"):
            adm.read_pinned([bad])
    with pytest.raises(ValueError, match="missing"):
        adm.read_pinned([tmp_path / "missing.json"])
