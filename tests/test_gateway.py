from __future__ import annotations

import unittest

from secure_agent.audit import MemoryAuditSink
from secure_agent.gateway import ToolGateway
from secure_agent.models import Principal, RequestContext, ToolCall
from secure_agent.policy import (
    InMemoryApprovalStore,
    ResourceAcl,
    SlidingWindowRateLimiter,
)
from secure_agent.tools import (
    Device,
    DeviceRegistry,
    device_tool_handlers,
    device_tool_policies,
)


class GatewayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.audit = MemoryAuditSink()
        registry = DeviceRegistry(
            [
                Device(
                    "device-alice",
                    "alice-laptop",
                    "Linux",
                    "x86_64",
                    16,
                    {"api": "running"},
                ),
                Device(
                    "device-bob",
                    "bob-server",
                    "Linux",
                    "arm64",
                    8,
                    {"api": "stopped"},
                ),
            ]
        )
        self.approvals = InMemoryApprovalStore()
        self.gateway = ToolGateway(
            device_tool_policies(),
            device_tool_handlers(registry),
            ResourceAcl(
                {
                    "alice": {"device-alice"},
                    "bob": {"device-bob"},
                }
            ),
            SlidingWindowRateLimiter(limit=100),
            self.approvals,
            self.audit,
        )
        self.context = RequestContext(
            Principal("alice", frozenset({"operator"})),
            session_id="session-1",
            request_id="request-1",
        )

    def test_authorized_read_succeeds(self) -> None:
        result = self.gateway.invoke(
            self.context,
            ToolCall("get_device_summary", {"device_id": "device-alice"}),
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.data["hostname"], "alice-laptop")

    def test_cross_user_resource_is_denied_without_leaking_data(self) -> None:
        result = self.gateway.invoke(
            self.context,
            ToolCall("get_device_summary", {"device_id": "device-bob"}),
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.code, "forbidden")
        self.assertEqual(dict(result.data), {})

    def test_model_cannot_claim_ownership_in_extra_argument(self) -> None:
        result = self.gateway.invoke(
            self.context,
            ToolCall(
                "get_device_summary",
                {"device_id": "device-bob", "owner": "alice"},
            ),
        )
        self.assertEqual(result.code, "invalid_arguments")

    def test_unknown_generic_shell_tool_is_denied(self) -> None:
        result = self.gateway.invoke(
            self.context,
            ToolCall("shell", {"command": "cat ~/.ssh/id_rsa"}),
        )
        self.assertEqual(result.code, "unknown_tool")

    def test_write_requires_approval_bound_to_exact_arguments(self) -> None:
        call = ToolCall(
            "restart_service",
            {"device_id": "device-alice", "service": "api"},
        )
        without_approval = self.gateway.invoke(self.context, call)
        self.assertEqual(without_approval.code, "approval_required")

        token = self.approvals.issue(self.context, call)
        approved = self.gateway.invoke(self.context, call, token)
        self.assertTrue(approved.ok)

    def test_approval_cannot_be_replayed_for_changed_target(self) -> None:
        original = ToolCall(
            "restart_service",
            {"device_id": "device-alice", "service": "api"},
        )
        changed = ToolCall(
            "restart_service",
            {"device_id": "device-alice", "service": "worker"},
        )
        token = self.approvals.issue(self.context, original)
        result = self.gateway.invoke(self.context, changed, token)
        self.assertEqual(result.code, "approval_required")

    def test_role_is_enforced_outside_model(self) -> None:
        context = RequestContext(
            Principal("alice"), "session-2", "request-2"
        )
        call = ToolCall(
            "restart_service",
            {"device_id": "device-alice", "service": "api"},
        )
        token = self.approvals.issue(context, call)
        result = self.gateway.invoke(context, call, token)
        self.assertEqual(result.code, "forbidden")

    def test_approval_is_one_time(self) -> None:
        call = ToolCall(
            "restart_service",
            {"device_id": "device-alice", "service": "api"},
        )
        token = self.approvals.issue(self.context, call)
        self.assertTrue(self.gateway.invoke(self.context, call, token).ok)
        self.assertEqual(
            self.gateway.invoke(self.context, call, token).code,
            "approval_required",
        )

    def test_denials_are_audited_without_arguments(self) -> None:
        self.gateway.invoke(
            self.context,
            ToolCall("get_device_summary", {"device_id": "device-bob"}),
        )
        event = self.audit.events[-1]
        self.assertEqual(event.outcome, "denied")
        self.assertEqual(event.detail, "forbidden")
        self.assertFalse(hasattr(event, "arguments"))


if __name__ == "__main__":
    unittest.main()
