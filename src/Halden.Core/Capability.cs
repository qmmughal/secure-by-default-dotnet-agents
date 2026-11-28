namespace Halden.Core;

// [start:capability]
/// <summary>What a tool can do to the world. Tools declare this; audits
/// read it.</summary>
[Flags]
public enum Capability
{
    None = 0,
    /// <summary>Returns data the attacker should not be able to
    /// see.</summary>
    ReadsPrivateData = 1,
    /// <summary>Returns text an outsider can influence (email, web pages,
    /// uploaded files).</summary>
    ReadsUntrustedContent = 2,
    /// <summary>Can move information out of the system (email, HTTP,
    /// rendered links).</summary>
    CommunicatesExternally = 4,
    /// <summary>Changes records or configuration.</summary>
    ChangesState = 8,
    /// <summary>Issues credits, refunds, payments.</summary>
    MovesMoney = 16,
}

[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class CapabilityAttribute(Capability capability) : Attribute
{
    public Capability Capability { get; } = capability;
}
// [end:capability]
