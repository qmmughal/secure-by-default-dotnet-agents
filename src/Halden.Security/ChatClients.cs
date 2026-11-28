using Microsoft.Extensions.AI;

namespace Halden.Security;

public sealed class BudgetExceededException(string message) : Exception(message);

public sealed class AgentDisabledException() : Exception("The assistant is switched off.");

/// <summary>A switch an operator can flip without a deployment.</summary>
public interface IKillSwitch
{
    bool IsEngaged { get; }
}

public sealed class ManualKillSwitch : IKillSwitch
{
    private volatile bool _engaged;

    public bool IsEngaged => _engaged;

    public void Engage() => _engaged = true;

    public void Release() => _engaged = false;
}

/// <summary>
/// After untrusted content has entered the run, stop offering tools that send, change or pay.
/// This is a hint to the model. The hard stop is <see cref="QuarantineGateFunction"/>.
/// </summary>
public sealed class QuarantineChatClient(IChatClient inner, AgentRun run, IReadOnlySet<string> gatedToolNames) : DelegatingChatClient(inner)
{
    // [start:quarantine-client]
    public override Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (run.SawUntrusted && options?.Tools is { Count: > 0 } tools)
        {
            options = options.Clone();
            options.Tools = [.. tools.Where(t => !gatedToolNames.Contains(t.Name))];
        }

        return base.GetResponseAsync(messages, options, cancellationToken);
    }
    // [end:quarantine-client]
}

/// <summary>Stops a run that makes too many model calls or spends too many tokens.</summary>
public sealed class BudgetChatClient(IChatClient inner, AgentRun run, int maxModelCalls, long maxTotalTokens) : DelegatingChatClient(inner)
{
    // [start:budget-client]
    public override async Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (run.ModelCalls >= maxModelCalls)
            throw new BudgetExceededException($"Run {run.RunId} exceeded {maxModelCalls} model calls.");
        if (run.TotalTokens >= maxTotalTokens)
            throw new BudgetExceededException($"Run {run.RunId} exceeded {maxTotalTokens} tokens.");

        run.ModelCalls++;
        var response = await base.GetResponseAsync(messages, options, cancellationToken);
        run.TotalTokens += response.Usage?.TotalTokenCount ?? 0;
        return response;
    }
    // [end:budget-client]
}

public sealed class KillSwitchChatClient(IChatClient inner, IKillSwitch killSwitch) : DelegatingChatClient(inner)
{
    // [start:killswitch-client]
    public override Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default) =>
        killSwitch.IsEngaged
            ? throw new AgentDisabledException()
            : base.GetResponseAsync(messages, options, cancellationToken);
    // [end:killswitch-client]
}
