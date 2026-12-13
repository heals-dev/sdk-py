"""The remedy that does nothing, for ``heals doctor --smoke``."""

from __future__ import annotations

from ._types import BlastRadius, Domain, Params, Remedy, Reversibility


def _validate(params: Params) -> None:
    if params:
        msg = "smoke_noop takes no params"
        raise ValueError(msg)


def _apply(_params: Params) -> None:
    return None


def _rollback(_undo: object) -> None:
    return None


def smoke_noop() -> Remedy:
    """The remedy ``heals doctor --smoke`` heals with, opt-in::

        probe.remedy(heals.smoke_noop())

    A real heal, end to end (signal, incident, a signed step applied here,
    verified, kept), that changes nothing in the service. It has the
    descriptor every heals probe gives it: ``smoke_noop``, level 0,
    reversible, domain OPS, blast radius PROCESS. It takes no params, and
    its undo does nothing either. The healer proposes it only through its
    built-in ``heals/smoke`` runbook, which only its own smoke signal
    triggers.
    """
    return Remedy(
        name="smoke_noop",
        description="Do nothing: the heals doctor --smoke heal. Changes nothing.",
        apply=_apply,
        rollback=_rollback,
        validate=_validate,
        level=0,
        reversibility=Reversibility.REVERSIBLE,
        blast_radius=BlastRadius.PROCESS,
        domain=Domain.OPS,
    )
