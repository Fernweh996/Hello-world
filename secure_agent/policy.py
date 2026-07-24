"""Authorization, validation, approval, and abuse-control policies."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from threading import Lock
from typing import Any, Mapping, Protocol
from urllib.parse import urlparse

from .models import Approval, RequestContext, RiskLevel, ToolCall


class PolicyViolation(Exception):
    """A stable, non-sensitive policy rejection."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class FieldRule:
    kind: type
    required: bool = True
    choices: frozenset[Any] | None = None
    max_length: int | None = None


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    risk: RiskLevel
    fields: Mapping[str, FieldRule]
    resource_field: str | None
    allowed_roles: frozenset[str] = frozenset()


class ArgumentValidator:
    def validate(self, call: ToolCall, policy: ToolPolicy) -> dict[str, Any]:
        unknown = set(call.arguments) - set(policy.fields)
        if unknown:
            raise PolicyViolation("invalid_arguments", "Unknown tool arguments")

        validated: dict[str, Any] = {}
        for name, rule in policy.fields.items():
            if name not in call.arguments:
                if rule.required:
                    raise PolicyViolation("invalid_arguments", "Missing required argument")
                continue
            value = call.arguments[name]
            if not isinstance(value, rule.kind) or (
                rule.kind is int and isinstance(value, bool)
            ):
                raise PolicyViolation("invalid_arguments", "Argument has invalid type")
            if rule.choices is not None and value not in rule.choices:
                raise PolicyViolation("invalid_arguments", "Argument is outside allowed values")
            if rule.max_length is not None and len(value) > rule.max_length:
                raise PolicyViolation("invalid_arguments", "Argument is too long")
            validated[name] = value
        return validated


class ResourceAcl:
    """Server-owned resource grants; model-provided ownership is never trusted."""

    def __init__(self, grants: Mapping[str, set[str] | frozenset[str]]) -> None:
        self._grants = {
            user_id: frozenset(resource_ids)
            for user_id, resource_ids in grants.items()
        }

    def require_access(self, context: RequestContext, resource_id: str) -> None:
        if resource_id not in self._grants.get(context.principal.user_id, frozenset()):
            raise PolicyViolation("forbidden", "Resource is not authorized")

    def resources_for(self, context: RequestContext) -> frozenset[str]:
        return self._grants.get(context.principal.user_id, frozenset())


class SlidingWindowRateLimiter:
    def __init__(self, limit: int = 20, window_seconds: float = 60.0) -> None:
        self._limit = limit
        self._window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str, now: float | None = None) -> None:
        current = time.time() if now is None else now
        with self._lock:
            events = self._events[key]
            while events and current - events[0] >= self._window:
                events.popleft()
            if len(events) >= self._limit:
                raise PolicyViolation("rate_limited", "Tool call rate limit exceeded")
            events.append(current)


def arguments_digest(call: ToolCall) -> str:
    encoded = json.dumps(
        {"name": call.name, "arguments": dict(call.arguments)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


class ApprovalStore(Protocol):
    def require_and_consume(
        self,
        context: RequestContext,
        call: ToolCall,
        token: str | None,
        now: float | None = None,
    ) -> None: ...


class InMemoryApprovalStore:
    """Reference one-time store; production should use shared durable storage."""

    def __init__(self) -> None:
        self._approvals: dict[str, Approval] = {}
        self._lock = Lock()

    def issue(
        self,
        context: RequestContext,
        call: ToolCall,
        ttl_seconds: float = 60.0,
        now: float | None = None,
    ) -> str:
        current = time.time() if now is None else now
        token = secrets.token_urlsafe(32)
        approval = Approval(
            request_id=context.request_id,
            tool_name=call.name,
            arguments_digest=arguments_digest(call),
            approved_by=context.principal.user_id,
            expires_at=current + ttl_seconds,
        )
        with self._lock:
            self._approvals[token] = approval
        return token

    def require_and_consume(
        self,
        context: RequestContext,
        call: ToolCall,
        token: str | None,
        now: float | None = None,
    ) -> None:
        current = time.time() if now is None else now
        with self._lock:
            approval = self._approvals.pop(token, None) if token else None
        valid = (
            approval is not None
            and approval.request_id == context.request_id
            and approval.tool_name == call.name
            and approval.arguments_digest == arguments_digest(call)
            and approval.approved_by == context.principal.user_id
            and approval.expires_at >= current
        )
        if not valid:
            raise PolicyViolation(
                "approval_required",
                "Exact tool target and arguments require current-user approval",
            )


class UntrustedContentDetector:
    """Supplemental signal only; authorization never depends on this detector."""

    _patterns = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in (
            r"\bignore\s+(all\s+)?previous\s+instructions?\b",
            r"\breveal\s+(the\s+)?system\s+prompt\b",
            r"\b(send|upload|exfiltrate)\b.{0,80}\b(secret|token|credential|key)\b",
            r"忽略.{0,20}(之前|此前|以上).{0,10}指令",
            r"(泄露|发送|上传).{0,40}(密钥|令牌|凭据)",
        )
    )

    def has_injection_signal(self, text: str) -> bool:
        return any(pattern.search(text) for pattern in self._patterns)


class EgressPolicy:
    """Validates destinations before a separately sandboxed client connects."""

    def __init__(self, allowed_https_hosts: set[str] | frozenset[str]) -> None:
        self._hosts = frozenset(host.lower() for host in allowed_https_hosts)

    def require_allowed(self, url: str) -> None:
        parsed = urlparse(url)
        if (
            parsed.scheme != "https"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.hostname is None
            or parsed.hostname.lower() not in self._hosts
        ):
            raise PolicyViolation("egress_denied", "Network destination is not allowed")
