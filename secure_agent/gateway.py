"""Authoritative gateway between probabilistic model output and trusted tools."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import Any

from .audit import AuditSink
from .models import AuditEvent, RequestContext, RiskLevel, ToolCall, ToolResult
from .policy import (
    ApprovalStore,
    ArgumentValidator,
    PolicyViolation,
    ResourceAcl,
    SlidingWindowRateLimiter,
    ToolPolicy,
)

ToolHandler = Callable[[Mapping[str, Any], RequestContext], Mapping[str, Any]]


class ToolGateway:
    def __init__(
        self,
        policies: Mapping[str, ToolPolicy],
        handlers: Mapping[str, ToolHandler],
        acl: ResourceAcl,
        rate_limiter: SlidingWindowRateLimiter,
        approval_store: ApprovalStore,
        audit: AuditSink,
    ) -> None:
        if set(policies) != set(handlers):
            raise ValueError("Every tool policy must have exactly one handler")
        self._policies = dict(policies)
        self._handlers = dict(handlers)
        self._acl = acl
        self._rate_limiter = rate_limiter
        self._approval_store = approval_store
        self._audit = audit
        self._validator = ArgumentValidator()

    def invoke(
        self,
        context: RequestContext,
        call: ToolCall,
        approval_token: str | None = None,
    ) -> ToolResult:
        policy = self._policies.get(call.name)
        resource_id: str | None = None
        try:
            if policy is None:
                raise PolicyViolation("unknown_tool", "Tool is not registered")
            self._rate_limiter.check(
                f"{context.principal.user_id}:{context.session_id}"
            )
            arguments = self._validator.validate(call, policy)

            if policy.allowed_roles and not (
                context.principal.roles & policy.allowed_roles
            ):
                raise PolicyViolation("forbidden", "Role is not authorized")

            if policy.resource_field is not None:
                resource_id = arguments[policy.resource_field]
                self._acl.require_access(context, resource_id)

            if policy.risk != RiskLevel.READ_ONLY:
                self._approval_store.require_and_consume(
                    context, call, approval_token
                )
            data = self._handlers[call.name](arguments, context)
            result = ToolResult(ok=True, code="ok", data=data)
            self._record(context, call.name, resource_id, policy.risk, "allowed", "ok")
            return result
        except PolicyViolation as error:
            self._record(
                context,
                call.name,
                resource_id,
                policy.risk if policy else None,
                "denied",
                error.code,
            )
            return ToolResult(ok=False, code=error.code)
        except Exception:
            self._record(
                context,
                call.name,
                resource_id,
                policy.risk if policy else None,
                "error",
                "handler_error",
            )
            return ToolResult(ok=False, code="tool_error")

    def _record(
        self,
        context: RequestContext,
        tool_name: str,
        resource_id: str | None,
        risk: RiskLevel | None,
        outcome: str,
        detail: str,
    ) -> None:
        self._audit.record(
            AuditEvent(
                timestamp=time.time(),
                request_id=context.request_id,
                session_id=context.session_id,
                user_id=context.principal.user_id,
                tool_name=tool_name,
                resource_id=resource_id,
                risk=risk,
                outcome=outcome,
                detail=detail,
            )
        )
