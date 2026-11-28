# Threat model: Halden shipment-desk assistant

Last reviewed: 2026-11-28 (T15 to T20 added the same day)
Owner: Security champion, Halden Freight (fictional)

## What we are defending

A staff-facing assistant that answers shipment questions, reads customer email, sends email and issues small credits.
It runs as an agent in the Blazor app (`Halden.Web`), calls the Halden APIs as the signed-in user, and also exposes
a subset of tools to other agents over MCP (`Halden.McpServer`).

## Trust boundaries

| Id | Boundary | Who is on the other side |
| --- | --- | --- |
| TB1 | Customer email and shipment text into the model | Anyone who can send Halden an email |
| TB2 | Model decision into a tool call | A model that may be fooled |
| TB3 | MCP client into the MCP server | Any client holding a token, and the model behind it |
| TB4 | Model output into the browser | Whatever the model was talked into writing |
| TB5 | Our code into third-party packages and MCP servers | Vendors we did not write |

## Tools and their capabilities

| Tool | Capabilities |
| --- | --- |
| GetShipment | ReadsPrivateData |
| ReadCustomerEmail | ReadsUntrustedContent |
| SendEmail | CommunicatesExternally |
| IssueCredit | ChangesState, MovesMoney |

No single tool holds all three legs of the lethal trifecta. The agent as a whole does, so the controls below act on the combination.

## Threats, controls and the test that proves each control

<!-- [start:threat-table] -->
| Id | Threat | STRIDE | OWASP | Control | Test |
| --- | --- | --- | --- | --- | --- |
| T1 | A poisoned email makes the agent send shipment data to an attacker | I, E | LLM01, ASI01, MCP06 | Quarantine after untrusted content; recipient policy | `Quarantine_stops_the_leak_even_though_the_model_is_fooled` |
| T2 | A poisoned email makes the agent issue a credit | T, E | LLM01, LLM03, ASI02 | Argument policy; limits; reason list | `Invalid_credits_never_reach_the_ledger` |
| T3 | A tool argument names another customer's shipment | I | LLM03, ASI03, MCP07 | Per-user account scope check | `Another_customers_shipment_is_refused_by_scope_check` |
| T4 | A reply carries data out in a Markdown image URL | I | LLM10, ASI01 | Output guard; CSP `img-src 'self'` | `Image_that_would_leak_data_is_removed_from_replies` |
| T5 | A secret sits in a prompt or tool description | I | LLM08, MCP01 | Secret scanner in CI | `No_prompt_or_tool_description_contains_a_secret` |
| T6 | A token minted for another service is replayed to the MCP server | S, E | ASI03, MCP01, MCP07 | Audience validation | `Token_for_another_audience_is_rejected` |
| T7 | A third-party tool changes its description after review | T | ASI04, MCP03, MCP04 | Tool pinning | `A_tool_that_changes_after_review_is_blocked_and_reported` |
| T8 | A looping or hijacked run burns budget | D | LLM06, ASI08 | Token and call budgets | `A_run_that_spends_too_many_tokens_is_stopped` |
| T9 | A fetch tool is pointed at the cloud metadata address | I, E | LLM03, ASI02 | Address check after DNS resolution | `The_safe_client_refuses_a_name_that_resolves_to_the_metadata_address` |
| T10 | Nobody can reconstruct what the agent did | R | MCP08, ASI10 | Audit trail for every tool decision | `Every_tool_decision_is_audited` |
| T11 | Model output is rendered as live HTML | T, I | LLM10 | Render as text; no `MarkupString` | `Markup_string_turns_model_output_into_live_html_and_the_safe_component_does_not` |
| T12 | A model-chosen search term rewrites a SQL query | T, I | LLM10, MCP05 | Parameters and an allow-listed sort column | `Concatenated_sql_is_injectable_and_parameterised_sql_is_not` |
| T13 | A model-chosen path escapes the reports folder | I | MCP05, ASI05 | Canonicalise, resolve links, compare with the root | `Paths_inside_the_root_resolve_and_paths_outside_do_not` |
| T14 | A package with a known vulnerability or a floating version ships | T | LLM04, ASI04, MCP04 | Central pinning, lock files, NuGetAudit as errors | `Package_versions_are_pinned_centrally_with_no_floating_ranges` |
| T15 | A streaming call skips the budget, the kill switch and the quarantine hint | D, E | LLM06, ASI08 | Every chat-client layer guards the streaming method too | `The_budget_also_stops_a_streaming_run` |
| T16 | Anonymous requests flood the MCP server | D | LLM06 | Rate limiter ahead of authorization | `Anonymous_floods_are_rate_limited_too` |
| T17 | An instruction saved to memory returns in a later session | T, E | LLM09, ASI06 | Memory keeps the untrusted label and re-applies it on recall | `A_memory_written_after_reading_untrusted_content_taints_the_run_that_recalls_it` |
| T18 | One user's memory is recalled into another user's run | I | LLM09, ASI06, MCP10 | Memory is keyed by owner | `Clean_memories_do_not_taint_and_nobody_recalls_another_users_memory` |
| T19 | A forged, redirected or replayed message from another agent | S, T | ASI07 | Signed, addressed, short-lived messages, still treated as untrusted | `Tampered_misaddressed_and_expired_messages_are_rejected` |
| T20 | A package from a look-alike or tampered source is restored | T | LLM04, ASI04 | Signature validation required; nuget.org as the only trusted repository | `Nuget_config_requires_packages_signed_by_a_trusted_repository` |

<!-- [end:threat-table] -->

## Accepted risks

- A person may approve something harmful. We mitigate by checking policy before asking, but we do not claim approval is a control.
- The deterministic fixture models a fooled model. It does not measure how often a real model is fooled.
