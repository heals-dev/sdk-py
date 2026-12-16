import datetime

from google.protobuf import struct_pb2 as _struct_pb2
from google.protobuf import timestamp_pb2 as _timestamp_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Domain(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DOMAIN_UNSPECIFIED: _ClassVar[Domain]
    DOMAIN_APP: _ClassVar[Domain]
    DOMAIN_INFRA: _ClassVar[Domain]
    DOMAIN_OPS: _ClassVar[Domain]

class Reversibility(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    REVERSIBILITY_UNSPECIFIED: _ClassVar[Reversibility]
    REVERSIBILITY_REVERSIBLE: _ClassVar[Reversibility]
    REVERSIBILITY_COMPENSATABLE: _ClassVar[Reversibility]
    REVERSIBILITY_FORWARD_ONLY: _ClassVar[Reversibility]

class BlastRadius(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    BLAST_RADIUS_UNSPECIFIED: _ClassVar[BlastRadius]
    BLAST_RADIUS_PROCESS: _ClassVar[BlastRadius]
    BLAST_RADIUS_SUBTREE: _ClassVar[BlastRadius]
    BLAST_RADIUS_APPLICATION: _ClassVar[BlastRadius]
    BLAST_RADIUS_NODE: _ClassVar[BlastRadius]
    BLAST_RADIUS_EXTERNAL: _ClassVar[BlastRadius]

class Severity(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    SEVERITY_UNSPECIFIED: _ClassVar[Severity]
    SEVERITY_DEBUG: _ClassVar[Severity]
    SEVERITY_INFO: _ClassVar[Severity]
    SEVERITY_WARNING: _ClassVar[Severity]
    SEVERITY_ERROR: _ClassVar[Severity]
    SEVERITY_CRITICAL: _ClassVar[Severity]

class Action(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ACTION_UNSPECIFIED: _ClassVar[Action]
    ACTION_APPLY: _ClassVar[Action]
    ACTION_ROLLBACK: _ClassVar[Action]

class Outcome(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    OUTCOME_UNSPECIFIED: _ClassVar[Outcome]
    OUTCOME_APPLIED: _ClassVar[Outcome]
    OUTCOME_ROLLED_BACK: _ClassVar[Outcome]
    OUTCOME_REJECTED: _ClassVar[Outcome]
    OUTCOME_FAILED: _ClassVar[Outcome]

class RejectReason(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    REJECT_REASON_UNSPECIFIED: _ClassVar[RejectReason]
    REJECT_REASON_BAD_SIGNATURE: _ClassVar[RejectReason]
    REJECT_REASON_PATIENT_MISMATCH: _ClassVar[RejectReason]
    REJECT_REASON_EXPIRED: _ClassVar[RejectReason]
    REJECT_REASON_REPLAY: _ClassVar[RejectReason]
    REJECT_REASON_UNKNOWN_REMEDY: _ClassVar[RejectReason]
    REJECT_REASON_KILL_SWITCH: _ClassVar[RejectReason]
    REJECT_REASON_RATE_LIMITED: _ClassVar[RejectReason]
    REJECT_REASON_INVALID_PARAMS: _ClassVar[RejectReason]
DOMAIN_UNSPECIFIED: Domain
DOMAIN_APP: Domain
DOMAIN_INFRA: Domain
DOMAIN_OPS: Domain
REVERSIBILITY_UNSPECIFIED: Reversibility
REVERSIBILITY_REVERSIBLE: Reversibility
REVERSIBILITY_COMPENSATABLE: Reversibility
REVERSIBILITY_FORWARD_ONLY: Reversibility
BLAST_RADIUS_UNSPECIFIED: BlastRadius
BLAST_RADIUS_PROCESS: BlastRadius
BLAST_RADIUS_SUBTREE: BlastRadius
BLAST_RADIUS_APPLICATION: BlastRadius
BLAST_RADIUS_NODE: BlastRadius
BLAST_RADIUS_EXTERNAL: BlastRadius
SEVERITY_UNSPECIFIED: Severity
SEVERITY_DEBUG: Severity
SEVERITY_INFO: Severity
SEVERITY_WARNING: Severity
SEVERITY_ERROR: Severity
SEVERITY_CRITICAL: Severity
ACTION_UNSPECIFIED: Action
ACTION_APPLY: Action
ACTION_ROLLBACK: Action
OUTCOME_UNSPECIFIED: Outcome
OUTCOME_APPLIED: Outcome
OUTCOME_ROLLED_BACK: Outcome
OUTCOME_REJECTED: Outcome
OUTCOME_FAILED: Outcome
REJECT_REASON_UNSPECIFIED: RejectReason
REJECT_REASON_BAD_SIGNATURE: RejectReason
REJECT_REASON_PATIENT_MISMATCH: RejectReason
REJECT_REASON_EXPIRED: RejectReason
REJECT_REASON_REPLAY: RejectReason
REJECT_REASON_UNKNOWN_REMEDY: RejectReason
REJECT_REASON_KILL_SWITCH: RejectReason
REJECT_REASON_RATE_LIMITED: RejectReason
REJECT_REASON_INVALID_PARAMS: RejectReason

class ProbeMessage(_message.Message):
    __slots__ = ("hello", "signals", "treatment_result", "query_result", "heartbeat")
    HELLO_FIELD_NUMBER: _ClassVar[int]
    SIGNALS_FIELD_NUMBER: _ClassVar[int]
    TREATMENT_RESULT_FIELD_NUMBER: _ClassVar[int]
    QUERY_RESULT_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    hello: Hello
    signals: SignalBatch
    treatment_result: TreatmentResult
    query_result: QueryResult
    heartbeat: Heartbeat
    def __init__(self, hello: _Optional[_Union[Hello, _Mapping]] = ..., signals: _Optional[_Union[SignalBatch, _Mapping]] = ..., treatment_result: _Optional[_Union[TreatmentResult, _Mapping]] = ..., query_result: _Optional[_Union[QueryResult, _Mapping]] = ..., heartbeat: _Optional[_Union[Heartbeat, _Mapping]] = ...) -> None: ...

class HealerMessage(_message.Message):
    __slots__ = ("welcome", "treatment", "query", "heartbeat", "refusal", "batch_ack", "result_ack")
    WELCOME_FIELD_NUMBER: _ClassVar[int]
    TREATMENT_FIELD_NUMBER: _ClassVar[int]
    QUERY_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    REFUSAL_FIELD_NUMBER: _ClassVar[int]
    BATCH_ACK_FIELD_NUMBER: _ClassVar[int]
    RESULT_ACK_FIELD_NUMBER: _ClassVar[int]
    welcome: Welcome
    treatment: TreatmentRequest
    query: Query
    heartbeat: Heartbeat
    refusal: Refusal
    batch_ack: BatchAck
    result_ack: ResultAck
    def __init__(self, welcome: _Optional[_Union[Welcome, _Mapping]] = ..., treatment: _Optional[_Union[TreatmentRequest, _Mapping]] = ..., query: _Optional[_Union[Query, _Mapping]] = ..., heartbeat: _Optional[_Union[Heartbeat, _Mapping]] = ..., refusal: _Optional[_Union[Refusal, _Mapping]] = ..., batch_ack: _Optional[_Union[BatchAck, _Mapping]] = ..., result_ack: _Optional[_Union[ResultAck, _Mapping]] = ...) -> None: ...

class Hello(_message.Message):
    __slots__ = ("patient", "probe_kind", "probe_version", "protocol_version", "remedies", "vitals", "queries", "probe_nonce")
    PATIENT_FIELD_NUMBER: _ClassVar[int]
    PROBE_KIND_FIELD_NUMBER: _ClassVar[int]
    PROBE_VERSION_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_VERSION_FIELD_NUMBER: _ClassVar[int]
    REMEDIES_FIELD_NUMBER: _ClassVar[int]
    VITALS_FIELD_NUMBER: _ClassVar[int]
    QUERIES_FIELD_NUMBER: _ClassVar[int]
    PROBE_NONCE_FIELD_NUMBER: _ClassVar[int]
    patient: str
    probe_kind: str
    probe_version: str
    protocol_version: str
    remedies: _containers.RepeatedCompositeFieldContainer[RemedyDescriptor]
    vitals: _containers.RepeatedScalarFieldContainer[str]
    queries: _containers.RepeatedScalarFieldContainer[str]
    probe_nonce: bytes
    def __init__(self, patient: _Optional[str] = ..., probe_kind: _Optional[str] = ..., probe_version: _Optional[str] = ..., protocol_version: _Optional[str] = ..., remedies: _Optional[_Iterable[_Union[RemedyDescriptor, _Mapping]]] = ..., vitals: _Optional[_Iterable[str]] = ..., queries: _Optional[_Iterable[str]] = ..., probe_nonce: _Optional[bytes] = ...) -> None: ...

class Welcome(_message.Message):
    __slots__ = ("session_id", "server_time", "max_batch_size", "heartbeat_seconds", "protocol_version")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    SERVER_TIME_FIELD_NUMBER: _ClassVar[int]
    MAX_BATCH_SIZE_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_VERSION_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    server_time: _timestamp_pb2.Timestamp
    max_batch_size: int
    heartbeat_seconds: int
    protocol_version: str
    def __init__(self, session_id: _Optional[str] = ..., server_time: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., max_batch_size: _Optional[int] = ..., heartbeat_seconds: _Optional[int] = ..., protocol_version: _Optional[str] = ...) -> None: ...

class Refusal(_message.Message):
    __slots__ = ("reason", "detail")
    REASON_FIELD_NUMBER: _ClassVar[int]
    DETAIL_FIELD_NUMBER: _ClassVar[int]
    reason: str
    detail: str
    def __init__(self, reason: _Optional[str] = ..., detail: _Optional[str] = ...) -> None: ...

class Heartbeat(_message.Message):
    __slots__ = ("at",)
    AT_FIELD_NUMBER: _ClassVar[int]
    at: _timestamp_pb2.Timestamp
    def __init__(self, at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ...) -> None: ...

class RemedyDescriptor(_message.Message):
    __slots__ = ("name", "domain", "level", "reversibility", "blast_radius", "description", "params_schema")
    NAME_FIELD_NUMBER: _ClassVar[int]
    DOMAIN_FIELD_NUMBER: _ClassVar[int]
    LEVEL_FIELD_NUMBER: _ClassVar[int]
    REVERSIBILITY_FIELD_NUMBER: _ClassVar[int]
    BLAST_RADIUS_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    PARAMS_SCHEMA_FIELD_NUMBER: _ClassVar[int]
    name: str
    domain: Domain
    level: int
    reversibility: Reversibility
    blast_radius: BlastRadius
    description: str
    params_schema: str
    def __init__(self, name: _Optional[str] = ..., domain: _Optional[_Union[Domain, str]] = ..., level: _Optional[int] = ..., reversibility: _Optional[_Union[Reversibility, str]] = ..., blast_radius: _Optional[_Union[BlastRadius, str]] = ..., description: _Optional[str] = ..., params_schema: _Optional[str] = ...) -> None: ...

class Signal(_message.Message):
    __slots__ = ("id", "source", "type", "subject", "time", "data", "patient", "severity", "fingerprint")
    ID_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    TYPE_FIELD_NUMBER: _ClassVar[int]
    SUBJECT_FIELD_NUMBER: _ClassVar[int]
    TIME_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    PATIENT_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    FINGERPRINT_FIELD_NUMBER: _ClassVar[int]
    id: str
    source: str
    type: str
    subject: str
    time: _timestamp_pb2.Timestamp
    data: _struct_pb2.Struct
    patient: str
    severity: Severity
    fingerprint: str
    def __init__(self, id: _Optional[str] = ..., source: _Optional[str] = ..., type: _Optional[str] = ..., subject: _Optional[str] = ..., time: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., data: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., patient: _Optional[str] = ..., severity: _Optional[_Union[Severity, str]] = ..., fingerprint: _Optional[str] = ...) -> None: ...

class SignalBatch(_message.Message):
    __slots__ = ("signals", "dropped", "batch_id")
    SIGNALS_FIELD_NUMBER: _ClassVar[int]
    DROPPED_FIELD_NUMBER: _ClassVar[int]
    BATCH_ID_FIELD_NUMBER: _ClassVar[int]
    signals: _containers.RepeatedCompositeFieldContainer[Signal]
    dropped: int
    batch_id: int
    def __init__(self, signals: _Optional[_Iterable[_Union[Signal, _Mapping]]] = ..., dropped: _Optional[int] = ..., batch_id: _Optional[int] = ...) -> None: ...

class BatchAck(_message.Message):
    __slots__ = ("batch_id", "accepted", "rejected", "retry")
    BATCH_ID_FIELD_NUMBER: _ClassVar[int]
    ACCEPTED_FIELD_NUMBER: _ClassVar[int]
    REJECTED_FIELD_NUMBER: _ClassVar[int]
    RETRY_FIELD_NUMBER: _ClassVar[int]
    batch_id: int
    accepted: int
    rejected: int
    retry: bool
    def __init__(self, batch_id: _Optional[int] = ..., accepted: _Optional[int] = ..., rejected: _Optional[int] = ..., retry: _Optional[bool] = ...) -> None: ...

class TreatmentStep(_message.Message):
    __slots__ = ("treatment_id", "step_index", "patient", "action", "remedy", "params", "undo_ref", "issued_at", "expires_at", "nonce", "session_id")
    TREATMENT_ID_FIELD_NUMBER: _ClassVar[int]
    STEP_INDEX_FIELD_NUMBER: _ClassVar[int]
    PATIENT_FIELD_NUMBER: _ClassVar[int]
    ACTION_FIELD_NUMBER: _ClassVar[int]
    REMEDY_FIELD_NUMBER: _ClassVar[int]
    PARAMS_FIELD_NUMBER: _ClassVar[int]
    UNDO_REF_FIELD_NUMBER: _ClassVar[int]
    ISSUED_AT_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    NONCE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    treatment_id: str
    step_index: int
    patient: str
    action: Action
    remedy: str
    params: _struct_pb2.Struct
    undo_ref: str
    issued_at: _timestamp_pb2.Timestamp
    expires_at: _timestamp_pb2.Timestamp
    nonce: bytes
    session_id: str
    def __init__(self, treatment_id: _Optional[str] = ..., step_index: _Optional[int] = ..., patient: _Optional[str] = ..., action: _Optional[_Union[Action, str]] = ..., remedy: _Optional[str] = ..., params: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., undo_ref: _Optional[str] = ..., issued_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., expires_at: _Optional[_Union[datetime.datetime, _timestamp_pb2.Timestamp, _Mapping]] = ..., nonce: _Optional[bytes] = ..., session_id: _Optional[str] = ...) -> None: ...

class SignedEnvelope(_message.Message):
    __slots__ = ("payload", "key_id", "signature", "algorithm")
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    KEY_ID_FIELD_NUMBER: _ClassVar[int]
    SIGNATURE_FIELD_NUMBER: _ClassVar[int]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    payload: bytes
    key_id: str
    signature: bytes
    algorithm: str
    def __init__(self, payload: _Optional[bytes] = ..., key_id: _Optional[str] = ..., signature: _Optional[bytes] = ..., algorithm: _Optional[str] = ...) -> None: ...

class TreatmentRequest(_message.Message):
    __slots__ = ("envelope",)
    ENVELOPE_FIELD_NUMBER: _ClassVar[int]
    envelope: SignedEnvelope
    def __init__(self, envelope: _Optional[_Union[SignedEnvelope, _Mapping]] = ...) -> None: ...

class TreatmentResult(_message.Message):
    __slots__ = ("treatment_id", "step_index", "outcome", "reject_reason", "detail", "undo_ref", "duration_ms", "evidence", "session_id")
    TREATMENT_ID_FIELD_NUMBER: _ClassVar[int]
    STEP_INDEX_FIELD_NUMBER: _ClassVar[int]
    OUTCOME_FIELD_NUMBER: _ClassVar[int]
    REJECT_REASON_FIELD_NUMBER: _ClassVar[int]
    DETAIL_FIELD_NUMBER: _ClassVar[int]
    UNDO_REF_FIELD_NUMBER: _ClassVar[int]
    DURATION_MS_FIELD_NUMBER: _ClassVar[int]
    EVIDENCE_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    treatment_id: str
    step_index: int
    outcome: Outcome
    reject_reason: RejectReason
    detail: str
    undo_ref: str
    duration_ms: int
    evidence: _struct_pb2.Struct
    session_id: str
    def __init__(self, treatment_id: _Optional[str] = ..., step_index: _Optional[int] = ..., outcome: _Optional[_Union[Outcome, str]] = ..., reject_reason: _Optional[_Union[RejectReason, str]] = ..., detail: _Optional[str] = ..., undo_ref: _Optional[str] = ..., duration_ms: _Optional[int] = ..., evidence: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., session_id: _Optional[str] = ...) -> None: ...

class ResultAck(_message.Message):
    __slots__ = ("treatment_id", "step_index")
    TREATMENT_ID_FIELD_NUMBER: _ClassVar[int]
    STEP_INDEX_FIELD_NUMBER: _ClassVar[int]
    treatment_id: str
    step_index: int
    def __init__(self, treatment_id: _Optional[str] = ..., step_index: _Optional[int] = ...) -> None: ...

class Query(_message.Message):
    __slots__ = ("query_id", "name", "args")
    QUERY_ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ARGS_FIELD_NUMBER: _ClassVar[int]
    query_id: str
    name: str
    args: _struct_pb2.Struct
    def __init__(self, query_id: _Optional[str] = ..., name: _Optional[str] = ..., args: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ...) -> None: ...

class QueryResult(_message.Message):
    __slots__ = ("query_id", "ok", "result", "error")
    QUERY_ID_FIELD_NUMBER: _ClassVar[int]
    OK_FIELD_NUMBER: _ClassVar[int]
    RESULT_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    query_id: str
    ok: bool
    result: _struct_pb2.Struct
    error: str
    def __init__(self, query_id: _Optional[str] = ..., ok: _Optional[bool] = ..., result: _Optional[_Union[_struct_pb2.Struct, _Mapping]] = ..., error: _Optional[str] = ...) -> None: ...
