namespace Halden.Security;

/// <summary>Stable codes for refusals. Detections match on these, never on message text.</summary>
public static class DenialCodes
{
    public const string Quarantined = "quarantined";
    public const string OutOfScope = "out-of-scope";
    public const string Policy = "policy";
    public const string SwitchedOff = "switched-off";
    public const string Blocked = "blocked";
}

// [start:tool-denial]
/// <summary>
/// What a control returns to the model instead of running the tool. It is a
/// typed value, so the audit layer records the code without parsing text,
/// and a tool whose real output happens to start with "DENIED" is not
/// mistaken for a refusal.
/// </summary>
public sealed record ToolDenial(string Code, string Reason)
{
    public override string ToString() => $"DENIED ({Code}): {Reason}";
}
// [end:tool-denial]
