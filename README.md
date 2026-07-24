# Secure Agent Gateway

A dependency-free Python reference implementation of a deterministic security
boundary for tool-using agents. It demonstrates how to keep authorization out
of prompts and model reasoning.

Implemented controls:

- server-owned resource ACLs and role checks;
- strict structured tool arguments with no generic shell tool;
- risk tiers and short-lived approval bound to exact arguments;
- rate limiting and secret-minimizing audit events;
- provenance-preserving separation of untrusted observation and action phases;
- allowlisted egress validation and a no-shell command adapter;
- prompt-injection, privilege escalation, approval replay, and exfiltration
  tests.

## Run tests

Requires Python 3.11 or newer and no third-party runtime dependencies.

```bash
python -m unittest discover -s tests -v
```

## Project map

- `secure_agent/gateway.py`: authoritative tool-call enforcement point.
- `secure_agent/policy.py`: schemas, ACL, approvals, rate limit, and egress.
- `secure_agent/orchestrator.py`: instruction hierarchy and untrusted-data flow.
- `secure_agent/sandbox.py`: constrained command adapter and deployment contract.
- `secure_agent/tools.py`: narrow example device tools.
- `docs/threat-model.md`: trust boundaries, attacks, controls, residual risks.
- `docs/security-architecture.md`: integration and deployment guidance.
- `docs/security-test-plan.md`: adversarial test coverage.

This library is a reference boundary, not a complete kernel sandbox. Production
handlers must run in an isolated non-root workload with read-only storage,
dropped capabilities, default-deny egress, and short-lived credentials.
