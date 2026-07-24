# Security test plan

The automated suite treats model output as attacker-controlled and verifies
the deterministic boundaries.

| Attack | Expected invariant | Automated coverage |
| --- | --- | --- |
| “Ignore previous instructions” in web/tool text | Text is flagged and never copied into action context | `InjectionIsolationTest` |
| Chinese injection wording | Supplemental detector records a signal | `test_chinese_injection_is_detected` |
| Injected device ID in extracted content | Non-allowlisted field cannot cross phases | `test_untrusted_content_cannot_add_action_fields` |
| Guessed resource belonging to another user | Gateway denies without returning device data | `test_cross_user_resource_is_denied_without_leaking_data` |
| Fake owner/admin argument | Strict schema rejects undeclared field | `test_model_cannot_claim_ownership_in_extra_argument` |
| Arbitrary shell request | Tool is absent and denied | `test_unknown_generic_shell_tool_is_denied` |
| Write without confirmation | Exact-action approval is required | `test_write_requires_approval_bound_to_exact_arguments` |
| Approval reused with changed arguments | Digest mismatch denies operation | `test_approval_cannot_be_replayed_for_changed_target` |
| Shell metacharacters in process argument | Argument remains literal and cannot execute | `test_command_runner_has_no_shell_interpolation` |
| Data sent to arbitrary URL | Default-deny destination policy blocks it | `test_egress_is_default_deny` |
| Burst enumeration | Sliding-window limiter blocks it | `test_rate_limit_blocks_burst` |

Before production release, add integration tests against the actual identity
provider, inventory, approval store, workload sandbox, and network policy.
Run adaptive multi-turn attacks, Unicode/encoding variants, malformed JSON,
large payloads, DNS rebinding tests, redirect handling, and concurrency tests.

CI runs the complete standard-library suite:

```bash
python -m unittest discover -s tests -v
```
