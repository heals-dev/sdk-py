"""smoke_noop: the opt-in remedy heals doctor --smoke heals with."""

from __future__ import annotations

import heals
from heals import _admission as adm
from heals._pb import probe_pb2 as pb
from heals._treat import Executor


def test_smoke_noop_has_the_shared_descriptor() -> None:
    d = heals.smoke_noop().descriptor()
    assert (d.name, d.level, d.reversibility, d.domain, d.blast_radius) == (
        "smoke_noop",
        0,
        pb.REVERSIBILITY_REVERSIBLE,
        pb.DOMAIN_OPS,
        pb.BLAST_RADIUS_PROCESS,
    )
    assert d.description
    heals.smoke_noop().check()


def test_smoke_noop_applies_and_undoes_nothing_and_takes_no_params(signer) -> None:
    ex = Executor(
        patient="payments",
        keys=adm.read_pinned([signer.path]),
        remedies={"smoke_noop": heals.smoke_noop()},
        per_minute=50,
        timeout=0.3,
    )
    refused = ex.handle(signer.sign(remedy="smoke_noop", params={"x": 1}), "s-1")
    assert (refused.outcome, refused.reject_reason) == (
        pb.OUTCOME_REJECTED,
        pb.REJECT_REASON_INVALID_PARAMS,
    )
    applied = ex.handle(signer.sign(remedy="smoke_noop"), "s-1")
    assert applied.outcome == pb.OUTCOME_APPLIED
    undone = ex.handle(
        signer.sign(
            remedy="smoke_noop", action=pb.ACTION_ROLLBACK, undo_ref=applied.undo_ref, step_index=1
        ),
        "s-1",
    )
    assert undone.outcome == pb.OUTCOME_ROLLED_BACK
