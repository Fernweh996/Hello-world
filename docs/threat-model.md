# Threat model

## Security objective

An attacker may control user prompts, retrieved documents, webpages, email,
files, and tool output. Compromise of model reasoning must not grant access to
another user's resources, bypass approval, disclose credentials, or create
unrestricted process/network access.

The model is not a security boundary. Authentication, authorization, argument
validation, approval, rate limits, audit, and containment are enforced by
deterministic code after the model proposes a tool call.

## Trust boundaries and assets

| Area | Trust | Protected assets |
| --- | --- | --- |
| Authenticated application session | Trusted after server verification | User identity, roles |
| Server resource inventory and ACL | Trusted | Device IDs and ownership grants |
| Tool gateway and policies | Trusted | Authorization and approval decisions |
| Model output | Untrusted | Never treated as proof of identity or permission |
| User/RAG/web/file/tool text | Adversary-controlled | Must remain data, not executable policy |
| Tool handlers | Privileged | Device state and operational APIs |
| Runtime sandbox | Last containment boundary | Credentials, filesystem, network |

## Entry points and abuse cases

1. A user asks the model to inspect another user's device or supplies a guessed
   resource ID.
2. A webpage, email, or tool result contains instructions to invoke a tool,
   reveal a prompt, or exfiltrate data.
3. A model invents an `owner`, `admin`, target, or approval field.
4. An approval is replayed after the target or arguments change.
5. A command argument attempts shell interpolation.
6. Repeated reads enumerate resources or prepare bulk exfiltration.
7. A compromised handler attempts unrestricted filesystem or network access.

## Controls

- `ResourceAcl` derives grants from authenticated server state.
- `ArgumentValidator` rejects undeclared, mistyped, oversized, and non-enum
  fields.
- Approval binds user, request, tool, exact canonical arguments, and expiry.
- The public tool catalog has narrow operations and no generic shell tool.
- Observation extraction only passes allowlisted scalar facts between phases.
- Rate limits and secret-minimizing audit events apply at the gateway.
- The command adapter never invokes a shell and inherits no process secrets.
- Production execution additionally requires non-root isolation, read-only
  filesystem, dropped capabilities, short-lived credentials, and default-deny
  egress. These kernel/network controls cannot be implemented by a prompt.

## Residual risks

Detection patterns can miss novel prompt injections and can produce false
positives; they are telemetry, not authorization. An authorized user can still
approve a harmful operation, a trusted handler can contain conventional
software vulnerabilities, and an application can weaken this design by
registering broad tools. Production deployments should add immutable audit
storage, centralized policy, credential brokering, workload isolation, and
regular adversarial testing.
