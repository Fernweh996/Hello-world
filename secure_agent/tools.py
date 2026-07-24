"""Narrow example tools; intentionally no arbitrary shell interface."""

from __future__ import annotations

from dataclasses import dataclass, replace
from threading import Lock
from typing import Any, Mapping

from .models import RequestContext, RiskLevel
from .policy import FieldRule, ToolPolicy


@dataclass(frozen=True)
class Device:
    device_id: str
    hostname: str
    operating_system: str
    cpu: str
    memory_gib: int
    services: Mapping[str, str]


class DeviceRegistry:
    """Reference adapter; replace with a trusted inventory/control-plane API."""

    def __init__(self, devices: list[Device]) -> None:
        self._devices = {device.device_id: device for device in devices}
        self._lock = Lock()

    def get_summary(
        self, arguments: Mapping[str, Any], _context: RequestContext
    ) -> Mapping[str, Any]:
        device = self._devices[arguments["device_id"]]
        return {
            "device_id": device.device_id,
            "hostname": device.hostname,
            "operating_system": device.operating_system,
            "cpu": device.cpu,
            "memory_gib": device.memory_gib,
        }

    def restart_service(
        self, arguments: Mapping[str, Any], _context: RequestContext
    ) -> Mapping[str, Any]:
        device_id = arguments["device_id"]
        service = arguments["service"]
        with self._lock:
            device = self._devices[device_id]
            services = dict(device.services)
            services[service] = "running"
            self._devices[device_id] = replace(device, services=services)
        return {"device_id": device_id, "service": service, "status": "running"}


def device_tool_policies() -> dict[str, ToolPolicy]:
    return {
        "get_device_summary": ToolPolicy(
            name="get_device_summary",
            risk=RiskLevel.READ_ONLY,
            fields={
                "device_id": FieldRule(str, max_length=128),
            },
            resource_field="device_id",
        ),
        "restart_service": ToolPolicy(
            name="restart_service",
            risk=RiskLevel.REVERSIBLE_WRITE,
            fields={
                "device_id": FieldRule(str, max_length=128),
                "service": FieldRule(
                    str,
                    choices=frozenset({"api", "worker", "web"}),
                    max_length=32,
                ),
            },
            resource_field="device_id",
            allowed_roles=frozenset({"operator"}),
        ),
    }


def device_tool_handlers(registry: DeviceRegistry) -> dict[str, Any]:
    return {
        "get_device_summary": registry.get_summary,
        "restart_service": registry.restart_service,
    }
