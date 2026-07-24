# Security architecture

## Request flow

```text
authenticated request
        |
        v
authorized resource IDs ----> model context
                                  |
untrusted content -> fact extraction -> proposed structured ToolCall
                                  |
                                  v
                 deterministic ToolGateway
                 1. registered narrow tool
                 2. rate limit
                 3. strict schema
                 4. role and resource ACL
                 5. exact-action approval
                 6. handler
                 7. audit
                                  |
                                  v
                 isolated workload / trusted API
```

## Integration rules

1. Authenticate before constructing `RequestContext`. Never accept `user_id`,
   roles, or authorized resource IDs from model output or request text.
2. Fetch grants from the application's source of truth and construct
   `ResourceAcl` server-side.
3. Expose the model only to tool definitions returned by a controlled catalog.
   Do not register a generic shell, SQL, HTTP, or arbitrary file tool.
4. Pass the proposed `ToolCall` to `ToolGateway.invoke`; never call a handler
   directly from an agent loop.
5. For non-read-only tools, display the resolved target and canonical arguments
   to the authenticated user. Mint a short-lived `Approval` only after explicit
   confirmation.
6. Keep tool output in an untrusted envelope. Use `ObservationExtractor` to
   transfer only fields required by a later planning stage.
7. Export audit events to append-only centralized storage and alert on repeated
   denials, cross-resource attempts, bursts, and unexpected destinations.

## Risk tiers

| Tier | Examples | Requirement |
| --- | --- | --- |
| Read only | Non-sensitive device summary | ACL, schema, rate limit, audit |
| Reversible write | Restart an allowlisted service | Above plus exact-action approval and role |
| High impact | Delete, transfer funds, export sensitive records | Above plus stronger re-authentication and, where appropriate, dual control |

Sensitive reads should be classified as high impact even when they do not
modify state.

## Approval creation

Approval UI and API code should canonicalize the proposed call using
`arguments_digest(call)`. The signed or server-stored approval must bind:

- authenticated user;
- request ID;
- tool name;
- exact argument digest;
- short expiry.

Changing a service, resource, recipient, path, or destination invalidates the
approval. Do not treat a user's original natural-language prompt as approval
for a subsequently resolved action.

## Runtime deployment

`RestrictedCommandRunner` only removes shell expansion and limits process
inputs. It is not a complete sandbox. Run tool handlers in a separate workload
with:

- non-root UID and no privilege escalation;
- read-only root filesystem and a dedicated temporary directory;
- all Linux capabilities dropped and syscall restrictions;
- default-deny network policy with destination-specific proxies;
- short-lived credentials scoped to one operation and resource;
- CPU, memory, process, time, and output limits.

Keep the model-serving process outside this privileged workload. The tool
gateway should broker every operation and never expose credentials to the
model context.
