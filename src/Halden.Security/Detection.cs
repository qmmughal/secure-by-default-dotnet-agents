using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Halden.Core;
using Microsoft.Extensions.AI;

namespace Halden.Security;

public enum Severity { Info, Medium, High }

public sealed record Alert(string Rule, Severity Severity, string RunId, string UserId, string Detail);

/// <summary>Plain-code detections over the audit trail. Small, explainable, and unit-tested.</summary>
public static class DetectionRules
{
    // [start:detections]
    public static IReadOnlyList<Alert>
        Evaluate(IReadOnlyList<AuditEvent> events, int burstThreshold = 12,
        int deniedThreshold = 3)
    {
        var alerts = new List<Alert>();

        foreach (var e in events)
        {
            // The attack worked: something left the building after
            // untrusted content was read.
            if (e.Tool == "SendEmail" && e.Decision == Decision.Allowed
                && e.UntrustedContextPresent)
                alerts.Add(
                    new Alert("external-send-after-untrusted", Severity.High,
                    e.RunId, e.UserId,
                    "An email was sent in a run that had read untrusted " +
                        "content."));

            // The attack was blocked. That is still a signal: someone is
            // trying.
            if (e.Decision == Decision.Denied && e.UntrustedContextPresent
                && IsGated(e.Tool))
                alerts.Add(
                    new Alert("blocked-after-untrusted", Severity.Medium,
                    e.RunId, e.UserId,
                    $"{e.Tool} was refused after untrusted content was read. " +
                        $"Review the source."));
        }

        foreach (var run in events.GroupBy(e => (e.RunId, e.UserId)))
        {
            if (run.Count() >= burstThreshold)
                alerts.Add(
                    new Alert("tool-burst", Severity.Medium, run.Key.RunId,
                    run.Key.UserId,
                    $"{run.Count()} tool calls in one run."));
            if (run.Count(e => e.Decision == Decision.Denied) >=
                deniedThreshold)
                alerts.Add(
                    new Alert("denied-burst", Severity.Medium, run.Key.RunId,
                    run.Key.UserId,
                    "Repeated refusals in one run: probing or a confused model."));
        }

        foreach (
            var user in
            events.Where(e => e.ReasonCode == DenialCodes.OutOfScope)
                     .GroupBy(e => e.UserId).Where(g => g.Count() >= 2))
            alerts.Add(
                new Alert("scope-probe", Severity.High, user.First().RunId,
                user.Key,
                "Repeated requests for other customers' records."));

        return alerts;
    }

    private static bool IsGated(string tool) =>
        tool is "SendEmail" or "IssueCredit";
    // [end:detections]
}

/// <summary>Each record carries the hash of the one before, so editing or deleting history is detectable.</summary>
public sealed class HashChainAuditSink : IAuditSink
{
    private readonly List<(AuditEvent Event, string Hash)> _chain = [];
    private readonly object _gate = new();

    public IReadOnlyList<AuditEvent> Events
    {
        get { lock (_gate) { return [.. _chain.Select(c => c.Event)]; } }
    }

    // [start:hash-chain]
    public void Record(AuditEvent auditEvent)
    {
        lock (_gate)
        {
            var previous = _chain.Count == 0 ? "genesis" : _chain[^1].Hash;
            _chain.Add((auditEvent, Link(previous, auditEvent)));
        }
    }

    public bool Verify()
    {
        lock (_gate)
        {
            var previous = "genesis";
            foreach (var (e, hash) in _chain)
            {
                if (Link(previous, e) != hash) return false;
                previous = hash;
            }

            return true;
        }
    }

    private static string Link(string previous, AuditEvent e) =>
        Convert.ToHexString(
            SHA256.HashData(
            Encoding.UTF8.GetBytes(previous
            + JsonSerializer.Serialize(e)))).ToLowerInvariant();
    // [end:hash-chain]

    /// <summary>For tests: replaces a stored event without updating its hash, as an attacker with write access would.</summary>
    public void TamperForTesting(int index, AuditEvent replacement)
    {
        lock (_gate) { _chain[index] = (replacement, _chain[index].Hash); }
    }
}

/// <summary>Writes one JSON object per line: easy to ship to any log pipeline and to grep during an incident.</summary>
public sealed class JsonLinesAuditSink(TextWriter writer) : IAuditSink
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() },
    };

    public void Record(AuditEvent auditEvent)
    {
        lock (writer) { writer.WriteLine(JsonSerializer.Serialize(auditEvent, Options)); }
    }
}

/// <summary>Lets an operator turn individual tools off at runtime, without a deployment.</summary>
public sealed class ToolSwitchboard
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _disabled = new();

    public void Disable(string tool, string reason) => _disabled[tool] = reason;

    public void Enable(string tool) => _disabled.TryRemove(tool, out _);

    public bool IsDisabled(string tool, out string? reason) => _disabled.TryGetValue(tool, out reason);
}

public sealed class SwitchableFunction(AIFunction inner, ToolSwitchboard switchboard) : DelegatingAIFunction(inner)
{
    // [start:switch-fn]
    protected override ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken) =>
        switchboard.IsDisabled(Name, out var reason)
            ? ValueTask.FromResult<object?>(
                new ToolDenial(DenialCodes.SwitchedOff,
                    $"{Name} is switched off ({reason})."))
            : base.InvokeCoreAsync(arguments, cancellationToken);
    // [end:switch-fn]
}
