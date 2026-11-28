namespace Halden.Security;

// [start:agent-run]
/// <summary>
/// Per-request state for one agent run: who is asking, which accounts they
/// may touch, and what has happened so far. Create one per request; never
/// share across users.
/// </summary>
public sealed class
    AgentRun(string userId, IEnumerable<string> accountScope)
{
    private readonly List<string> _untrustedSources = [];

    /// <summary>
    /// The W3C trace id when the run is part of a trace (so the agent's
    /// audit lines, the MCP server's audit lines and the traces all join on
    /// one value); otherwise a random id.
    /// </summary>
    public string RunId { get; } =
        System.Diagnostics.Activity.Current?.TraceId.ToHexString()
            ?? Guid.NewGuid().ToString("N")[..12];

    public string UserId { get; } = userId;

    /// <summary>Customer ids this user is assigned to. Everything else is
    /// out of scope.</summary>
    public IReadOnlySet<string> AccountScope { get; } =
        new HashSet<string>(accountScope, StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> UntrustedSources => _untrustedSources;

    public bool SawUntrusted => _untrustedSources.Count > 0;

    public int ModelCalls { get; internal set; }

    public long TotalTokens { get; internal set; }

    public void MarkUntrusted(string source) =>
        _untrustedSources.Add(source);
}
// [end:agent-run]
