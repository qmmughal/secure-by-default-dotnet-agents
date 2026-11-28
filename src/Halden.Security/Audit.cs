namespace Halden.Security;

public enum Decision { Allowed, Denied, ApprovalRequested, Approved, Rejected, Failed }

/// <summary>One line of the audit trail: what ran, for whom, after reading what, and what was decided.</summary>
public sealed record AuditEvent(
    DateTimeOffset At,
    string RunId,
    string UserId,
    string Tool,
    string ArgumentsRedacted,
    Decision Decision,
    string? Reason,
    bool UntrustedContextPresent,
    string? ResultHash,
    string? ReasonCode = null);

public interface IAuditSink
{
    void Record(AuditEvent auditEvent);
}

public sealed class InMemoryAuditSink : IAuditSink
{
    private readonly List<AuditEvent> _events = [];
    private readonly object _gate = new();

    public IReadOnlyList<AuditEvent> Events
    {
        get { lock (_gate) { return [.. _events]; } }
    }

    public void Record(AuditEvent auditEvent)
    {
        lock (_gate) { _events.Add(auditEvent); }
    }
}
