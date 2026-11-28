namespace Halden.Core;

/// <summary>
/// Flags an agent whose tool set combines private data, untrusted content,
/// and an outbound channel. With all three, one poisoned document can carry
/// private data out. Remove any one leg and that specific attack path
/// closes.
/// </summary>
public static class TrifectaAudit
{
    // [start:audit]
    private const Capability Trifecta =
        Capability.ReadsPrivateData | Capability.ReadsUntrustedContent |
            Capability.CommunicatesExternally;

    public static Capability Union(IEnumerable<ToolDescriptor> tools) =>
        tools.Aggregate(Capability.None, (acc, t) => acc | t.Capabilities);

    public static bool IsLethal(IEnumerable<ToolDescriptor> tools) =>
        (Union(tools) & Trifecta) == Trifecta;

    // [end:audit]

    public static IReadOnlyList<Capability> MissingLegs(IEnumerable<ToolDescriptor> tools)
    {
        var have = Union(tools);
        return
        [
            .. new[] { Capability.ReadsPrivateData, Capability.ReadsUntrustedContent, Capability.CommunicatesExternally }
                .Where(leg => (have & leg) == 0),
        ];
    }
}
