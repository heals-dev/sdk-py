"""Public value types: remedies, signals, and their enums."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import Any, cast

from ._pb import probe_pb2 as pb

#: Params arrive as JSON: string keys, strings, booleans, numbers as float.
Params = Mapping[str, Any]


class HealsError(Exception):
    """A misuse of the probe: bad config, a bad remedy, a bad signal, or a
    Python that can't meet the TLS profile."""


class Reversibility(IntEnum):
    """Whether a remedy can be undone; the policy gate uses it with the level."""

    REVERSIBLE = pb.REVERSIBILITY_REVERSIBLE  # rollback restores the previous state
    COMPENSATABLE = pb.REVERSIBILITY_COMPENSATABLE  # another action restores the effect
    FORWARD_ONLY = pb.REVERSIBILITY_FORWARD_ONLY  # can't be undone


class BlastRadius(IntEnum):
    """How much a remedy touches."""

    PROCESS = pb.BLAST_RADIUS_PROCESS
    SUBTREE = pb.BLAST_RADIUS_SUBTREE
    APPLICATION = pb.BLAST_RADIUS_APPLICATION
    NODE = pb.BLAST_RADIUS_NODE
    EXTERNAL = pb.BLAST_RADIUS_EXTERNAL


class Domain(IntEnum):
    """Which part of the estate a remedy acts on."""

    APP = pb.DOMAIN_APP
    INFRA = pb.DOMAIN_INFRA
    OPS = pb.DOMAIN_OPS


@dataclass(frozen=True)
class Remedy:
    """One typed action the healer may ask this service for.

    ``validate`` raises to refuse params and must change nothing. ``apply``
    acts and returns what ``rollback`` needs to undo it. Each may be a plain
    function or a coroutine function.
    """

    name: str
    description: str
    apply: Callable[[Params], Any] | Callable[[Params], Awaitable[Any]]
    rollback: Callable[[Any], Any] | None = None
    validate: Callable[[Params], Any] | None = None
    level: int = 0
    reversibility: Reversibility = Reversibility.REVERSIBLE
    blast_radius: BlastRadius = BlastRadius.PROCESS
    domain: Domain = Domain.APP

    def check(self) -> None:
        """Raises ValueError when the remedy can't be registered."""
        if not self.name:
            msg = "heals: a remedy needs a name"
            raise ValueError(msg)
        if not 0 <= self.level <= 4:
            msg = f"heals: remedy {self.name!r}: level must be 0 to 4"
            raise ValueError(msg)
        if not self.description:
            msg = f"heals: remedy {self.name!r} needs a description"
            raise ValueError(msg)
        if self.reversibility != Reversibility.FORWARD_ONLY and self.rollback is None:
            msg = f"heals: remedy {self.name!r} can be undone, so it needs rollback"
            raise ValueError(msg)

    def descriptor(self) -> pb.RemedyDescriptor:
        """The remedy as Hello announces it."""
        return pb.RemedyDescriptor(
            name=self.name,
            domain=cast("pb.Domain", int(self.domain)),
            level=self.level,
            reversibility=cast("pb.Reversibility", int(self.reversibility)),
            blast_radius=cast("pb.BlastRadius", int(self.blast_radius)),
            description=self.description,
        )


@dataclass(frozen=True)
class Signal:
    """Something that went wrong, or a vital worth knowing."""

    kind: str  # crash, vital, telemetry, log, ...
    source: str  # what reports it, e.g. "worker": a name from the code, not a client's input
    subject: str = ""  # what it is about, e.g. "orders"
    severity: str = "error"  # debug, info, warning, error, critical
    data: Mapping[str, Any] = field(default_factory=dict)  # JSON-like, small, no secrets
    at: datetime | None = None  # default now
