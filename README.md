# secure-by-default-dotnet-agents

Companion repository for **Secure by Default: Defending .NET AI Agents, MCP Servers and APIs** by Qaiser Mehmood (2026).

> **Book:** Amazon link to follow (TBD).
> **Fictional company, fictional data.** Halden Freight and every name in this repository are invented; all domains end in `.example` or `.attacker.example`. Patterns, not production code. The attack material is toy-sized and defensive.

It is one small, realistic system, a freight shipment-desk assistant, secured chapter by chapter, with a passing test for every control. A deterministic "fooled model" fixture plays the worst case, so everything runs without an API key.

| Project | What it holds |
|---|---|
| `src/Halden.Core` | The fictional back office, the first-draft tools, capability declarations, the lethal-trifecta audit, the naive agent |
| `src/Halden.Security` | The controls: quarantine, argument policy, approval, output guard, budgets (streaming included), tool pinning, path guard, bounded process, container arguments, memory with taint, signed agent messages, typed refusals, audit, detections, hash chain, switchboard, safe telemetry |
| `src/Halden.TestKit` | `FooledModelChatClient`, a deterministic worst-case "fooled model" fixture (not a real model), and the scenario builder |
| `src/Halden.McpServer` | ASP.NET Core MCP server: protected-resource metadata, audience-checked JWTs with pinned algorithms, scopes with a `403 insufficient_scope` step-up challenge, `Mcp-Name` header cross-check, rate limit ahead of authorisation, audit with trace ids |
| `src/Halden.Web` | Blazor Web App and minimal API: resource-based authorisation, a typed API client that exchanges the user's token, SSRF-safe fetching, security headers, antiforgery, `security.txt` |
| `src/Halden.Identity`, `Halden.SemanticKernelFilters`, `Halden.Compliance` | Credential selection, a Semantic Kernel path filter, the CRA reporting clock |
| `src/Halden.RedTeam` | The attack corpus (`corpus/attacks.jsonl`, 14 attacks), the runner and the release gate |
| `tests/Halden.ChapterNN.Tests` | One test project per chapter (231 tests in total) |
| `docs/` | Threat model, approved-package and build-time-code allow-lists |
| `sbom/` | CycloneDX 1.6 and SPDX 2.2 SBOMs for the MCP server |
| `.github/workflows/` | `security.yml` (the gate: locked restore, vulnerable-package check, all tests; runs on pull requests, pushes to `main` and nightly) and `release.yml` (build provenance and SBOM attestation, runs on `v*` tags) |

```bash
dotnet build SecureByDefault.slnx -warnaserror
dotnet test --solution SecureByDefault.slnx
```

Requires the .NET 10 SDK (10.0.404 or a later 10.0.x feature band). No API keys; the tests make no external network calls (NuGet restore needs the network once). Some tests skip on Windows (symbolic links) or need Linux utilities (process tests).

To regenerate the SBOMs, see `scripts/make-sbom.sh`.

Licence: MIT. See `LICENSE`.

## Limits

- The fooled-model fixture is a set of regular expressions. It is a worst case, not a measurement of any real model.
- The `security.yml` workflow has run on GitHub and passed ([run 46163287627](https://github.com/qmmughal/secure-by-default-dotnet-agents/actions/runs/46163287627)). The `release.yml` workflow has not run yet, because no `v*` tag has been pushed, so no attestation has been produced or verified.
- The Kubernetes security-context snippet and the Azure identity example in the book are illustrative; the repository only constructs credentials and makes no network call. The container command line (`ContainerRunSpec`) is tested as arguments and has not been run against Docker.
- `src/Halden.Web/SecurityTxt.cs` has a fixed expiry date (31 October 2027); a test fails 30 days before it, as a reminder to renew it.
- Chapter 11 on the EU Cyber Resilience Act is engineering guidance, not legal advice.

The book's Appendix D lists everything that was not independently verified.
