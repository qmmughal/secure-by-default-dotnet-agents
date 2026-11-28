# secure-by-default-dotnet-agents

Companion repository for **Secure by Default: Defending .NET AI Agents, MCP Servers and APIs** by Qaiser Mehmood (2026).

> **Book:** Amazon link to follow (TBD).
> **Fictional company, fictional data.** Halden Freight and every name in this repository are invented; all domains end in `.example` or `.attacker.example`. Patterns, not production code. The attack material is toy-sized and defensive.

It is one small, realistic system, a freight shipment-desk assistant, secured chapter by chapter, with a passing test for every control. A deterministic "fooled model" fixture plays the worst case, so everything runs without an API key.

| Project | What it holds |
|---|---|
| `src/Halden.Core` | The fictional back office, the first-draft tools, capability declarations, the lethal-trifecta audit, the naive agent |
| `src/Halden.Security` | The controls: quarantine, argument policy, approval, output guard, budgets, tool pinning, path guard, bounded process, audit, detections, hash chain, switchboard |
| `src/Halden.TestKit` | `FooledModelChatClient`, a deterministic worst-case "fooled model" fixture (not a real model), and the scenario builder |
| `src/Halden.McpServer` | ASP.NET Core MCP server: protected-resource metadata, audience-checked JWTs, scopes, rate limit, audit |
| `src/Halden.Web` | Blazor Web App and minimal API: resource-based authorisation, SSRF-safe fetching, security headers, antiforgery, `security.txt` |
| `src/Halden.Identity`, `Halden.SemanticKernelFilters`, `Halden.Compliance` | Credential selection, a Semantic Kernel path filter, the CRA reporting clock |
| `src/Halden.RedTeam` | The attack corpus (`corpus/attacks.jsonl`), the runner and the release gate |
| `tests/Halden.ChapterNN.Tests` | One test project per chapter (207 tests in total) |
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

## Honest limits

- The fooled-model fixture is a set of regular expressions. It is a worst case, not a measurement of any real model.
- The two GitHub Actions workflows (`security.yml`, `release.yml`) were validated as YAML and their action SHAs were checked, but when this repository was prepared they had not yet run on GitHub. Check the Actions tab, and fix whatever the first run shows.
- The Kubernetes security-context snippet and the Azure identity example in the book are illustrative; the repository only constructs credentials and makes no network call.
- Chapter 11 on the EU Cyber Resilience Act is engineering guidance, not legal advice.

The book's Appendix D lists everything that was not independently verified.
