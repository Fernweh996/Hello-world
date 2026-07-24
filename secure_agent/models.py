"""Typed messages crossing the agent/tool trust boundary."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import Any, Mapping


class RiskLevel(IntEnum):
    READ_ONLY = 1
    REVERSIBLE_WRITE = 2
    HIGH_IMPACT = 3


@dataclass(frozen=True)
class Principal:
    user_id: str
    roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RequestContext:
    principal: Principal
    session_id: str
    request_id: str


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "arguments", MappingProxyType(dict(self.arguments)))


@dataclass(frozen=True)
class Approval:
    request_id: str
    tool_name: str
    arguments_digest: str
    approved_by: str
    expires_at: float


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    code: str
    data: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))


@dataclass(frozen=True)
class AuditEvent:
    timestamp: float
    request_id: str
    session_id: str
    user_id: str
    tool_name: str
    resource_id: str | None
    risk: RiskLevel | None
    outcome: str
    detail: str
