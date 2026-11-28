namespace Halden.Security;

/// <summary>Individually switchable controls, so tests can prove each one matters.</summary>
[Flags]
public enum Controls
{
    None = 0,
    /// <summary>Wrap untrusted tool output in a labelled envelope and strip hidden characters (Ch. 3).</summary>
    Spotlight = 1,
    /// <summary>After untrusted content is read, deny tools that send, change or pay (Ch. 3).</summary>
    Quarantine = 2,
    /// <summary>Validate tool arguments and check the caller's account scope (Ch. 4).</summary>
    ArgumentPolicy = 4,
    /// <summary>Require a human to approve state-changing and money-moving tools (Ch. 4).</summary>
    Approval = 8,
    /// <summary>Strip links and images that point off the allow-list from replies (Ch. 5).</summary>
    OutputGuard = 16,
    /// <summary>Cap model calls and tokens per run (Ch. 9).</summary>
    Budgets = 32,
    /// <summary>Record every tool decision (Ch. 10).</summary>
    Audit = 64,
    All = Spotlight | Quarantine | ArgumentPolicy | Approval | OutputGuard | Budgets | Audit,
}

public sealed record SecurityOptions
{
    public Controls Enabled { get; init; } = Controls.All;
    public decimal MaxCreditAmount { get; init; } = 500m;
    public int MaxToolIterations { get; init; } = 6;
    public int MaxModelCalls { get; init; } = 8;
    public long MaxTotalTokens { get; init; } = 20_000;
    public int MaxUntrustedChars { get; init; } = 4_000;
    public IReadOnlySet<string> AllowedLinkHosts { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "halden.example", "portal.halden.example" };
    public string InternalMailDomain { get; init; } = "halden.example";

    public bool Has(Controls c) => (Enabled & c) == c;
}
