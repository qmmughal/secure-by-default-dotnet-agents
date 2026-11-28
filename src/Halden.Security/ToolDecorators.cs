using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Halden.Core;
using Microsoft.Extensions.AI;

namespace Halden.Security;

/// <summary>
/// Wraps an untrusted-content tool. The run is always marked as having seen
/// untrusted content; when <paramref name="envelope"/> is true the result
/// is also wrapped in a labelled envelope.
/// </summary>
public sealed class UntrustedEnvelopeFunction(AIFunction inner, AgentRun run, int maxChars, bool envelope = true) : DelegatingAIFunction(inner)
{
    // [start:envelope-fn]
    protected override async ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        var result = await base.InvokeCoreAsync(arguments, cancellationToken);
        run.MarkUntrusted(Name);
        var text = ToolText.Of(result);
        return envelope ? UntrustedText.Envelope(Name, text, maxChars) : text;
    }
    // [end:envelope-fn]
}

/// <summary>
/// Once untrusted content is in the run, tools that send, change or pay are
/// denied at invocation time, even if the model asks for them by name.
/// </summary>
public sealed class QuarantineGateFunction(AIFunction inner, Capability capabilities, AgentRun run) : DelegatingAIFunction(inner)
{
    public const Capability Gated = Capability.CommunicatesExternally | Capability.ChangesState | Capability.MovesMoney;

    // [start:quarantine-fn]
    protected override ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        if (run.SawUntrusted && (capabilities & Gated) != 0)
        {
            return ValueTask.FromResult<object?>(
                new ToolDenial(DenialCodes.Quarantined,
                "This action is not available after reading untrusted content. " +
                "A person must review the situation and act."));
        }

        return base.InvokeCoreAsync(arguments, cancellationToken);
    }
    // [end:quarantine-fn]
}

/// <summary>Checks the arguments and the caller's account scope before the tool body runs.</summary>
public sealed class PolicyFunction(AIFunction inner, ToolPolicies policies, AgentRun run) : DelegatingAIFunction(inner)
{
    // [start:policy-fn]
    protected override ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        var decision = policies.Evaluate(Name, run, arguments);
        return decision.Allowed
            ? base.InvokeCoreAsync(arguments, cancellationToken)
            : ValueTask.FromResult<object?>(
                new ToolDenial(decision.Code ?? DenialCodes.Policy,
                    decision.Reason ?? "Refused."));
    }
    // [end:policy-fn]
}

/// <summary>Records every invocation, whether it ran or was refused further in.</summary>
public sealed class AuditingFunction(AIFunction inner, AgentRun run, IAuditSink sink, TimeProvider clock) : DelegatingAIFunction(inner)
{
    // [start:audit-fn]
    protected override async ValueTask<object?>
        InvokeCoreAsync(AIFunctionArguments arguments,
        CancellationToken cancellationToken)
    {
        var args = AuditFormat.Arguments(arguments);
        try
        {
            var result =
                await base.InvokeCoreAsync(arguments, cancellationToken);
            var denial = result as ToolDenial;      // typed: no string matching
            sink.Record(
                new AuditEvent(clock.GetUtcNow(), run.RunId, run.UserId, Name,
                args,
                denial is null ? Decision.Allowed : Decision.Denied,
                    denial?.Reason,
                run.SawUntrusted, AuditFormat.Hash(ToolText.Of(result)),
                    denial?.Code));
            return result;
        }
        catch (Exception ex)
        {
            sink.Record(
                new AuditEvent(clock.GetUtcNow(), run.RunId, run.UserId, Name,
                args,
                Decision.Failed, ex.GetType().Name, run.SawUntrusted, null));
            throw;
        }
    }
    // [end:audit-fn]
}

public static class AuditFormat
{
    private static readonly string[] SecretNames = ["password", "token", "secret", "apikey", "authorization"];

    /// <summary>Argument names and short values, with secret-looking arguments and long values masked.</summary>
    public static string Arguments(AIFunctionArguments args) =>
        string.Join("; ", args.Select(kv =>
        {
            var name = kv.Key;
            var value = kv.Value?.ToString() ?? "";
            if (SecretNames.Any(s => name.Contains(s, StringComparison.OrdinalIgnoreCase))) value = "***";
            else if (value.Length > 80) value = value[..80] + $"…(+{value.Length - 80} chars)";
            return $"{name}={value}";
        }));

    public static string Hash(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16].ToLowerInvariant();
}
