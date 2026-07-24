"""Last-resort process containment adapter for explicitly allowlisted commands."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from .policy import PolicyViolation


@dataclass(frozen=True)
class CommandPolicy:
    executable: Path
    fixed_prefix: tuple[str, ...] = ()
    timeout_seconds: float = 5.0
    max_output_bytes: int = 64 * 1024


class RestrictedCommandRunner:
    """No shell, no inherited secrets, fixed executable, bounded output/time.

    This is not a kernel sandbox. Deploy it inside a non-root container or VM
    with a read-only filesystem, dropped capabilities, and default-deny egress.
    """

    def __init__(
        self,
        policies: Mapping[str, CommandPolicy],
        working_directory: Path,
    ) -> None:
        self._policies = dict(policies)
        self._working_directory = working_directory.resolve(strict=True)

    def run(self, operation: str, arguments: Sequence[str]) -> str:
        policy = self._policies.get(operation)
        if policy is None:
            raise PolicyViolation("command_denied", "Operation is not allowlisted")
        if any(
            not isinstance(argument, str)
            or "\x00" in argument
            or len(argument) > 256
            for argument in arguments
        ):
            raise PolicyViolation("invalid_arguments", "Command argument is invalid")

        executable = policy.executable.resolve(strict=True)
        completed = subprocess.run(
            [str(executable), *policy.fixed_prefix, *arguments],
            cwd=self._working_directory,
            env={
                "PATH": "/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "HOME": str(self._working_directory),
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=policy.timeout_seconds,
            check=False,
        )
        output = completed.stdout[: policy.max_output_bytes]
        if len(completed.stdout) > policy.max_output_bytes:
            raise PolicyViolation("output_limited", "Command output exceeded limit")
        if completed.returncode != 0:
            raise PolicyViolation("command_failed", "Allowlisted command failed")
        return output.decode("utf-8", errors="replace")


def production_container_requirements() -> Mapping[str, object]:
    """Machine-readable deployment requirements for the outer sandbox."""

    return {
        "run_as_non_root": True,
        "read_only_root_filesystem": True,
        "drop_linux_capabilities": ["ALL"],
        "no_new_privileges": True,
        "default_deny_egress": True,
        "secret_delivery": "short-lived-per-request",
        "writable_paths": ["/tmp/agent"],
    }
