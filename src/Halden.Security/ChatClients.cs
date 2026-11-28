using System.Runtime.CompilerServices;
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
/// After untrusted content has entered the run, stop offering tools that
/// send, change or pay. This is a hint to the model. The hard stop is <see
/// cref="QuarantineGateFunction"/>.
/// </summary>
public sealed class QuarantineChatClient(IChatClient inner, AgentRun run, IReadOnlySet<string> gatedToolNames) : DelegatingChatClient(inner)
{
    // [start:quarantine-client]
    public override Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        return base.GetResponseAsync(messages, Filter(options),
            cancellationToken);
    }

    // Streaming is a second door into the same model. Every decorator must
    // guard both.
    public override IAsyncEnumerable<ChatResponseUpdate>
        GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        CancellationToken cancellationToken = default) =>
        base.GetStreamingResponseAsync(messages, Filter(options),
            cancellationToken);

    private ChatOptions? Filter(ChatOptions? options)
    {
        if (!run.SawUntrusted || options?.Tools is not { Count: > 0 } tools)
            return options;
        var filtered = options.Clone();
        filtered.Tools =
            [.. tools.Where(t => !gatedToolNames.Contains(t.Name))];
        return filtered;
    }
    // [end:quarantine-client]
}

/// <summary>Stops a run that makes too many model calls or spends too many tokens.</summary>
public sealed class BudgetChatClient(IChatClient inner, AgentRun run, int maxModelCalls, long maxTotalTokens) : DelegatingChatClient(inner)
{
    // [start:budget-client]
    public override async Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        Charge();
        var response =
            await base.GetResponseAsync(messages, options, cancellationToken);
        run.TotalTokens += response.Usage?.TotalTokenCount ?? 0;
        return response;
    }

    public override async IAsyncEnumerable<ChatResponseUpdate>
        GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        Charge();
        await foreach (var update in base.GetStreamingResponseAsync(
                           messages, options, cancellationToken))
        {
            // Streamed usage arrives as UsageContent, usually in the last
            // update.
            foreach (var usage in update.Contents.OfType<UsageContent>())
                run.TotalTokens += usage.Details.TotalTokenCount ?? 0;
            yield return update;
        }
    }

    private void Charge()
    {
        if (run.ModelCalls >= maxModelCalls)
            throw new BudgetExceededException(
                $"Run {run.RunId} exceeded {maxModelCalls} model calls.");
        if (run.TotalTokens >= maxTotalTokens)
            throw new BudgetExceededException(
                $"Run {run.RunId} exceeded {maxTotalTokens} tokens.");
        run.ModelCalls++;
    }
    // [end:budget-client]
}

public sealed class KillSwitchChatClient(IChatClient inner, IKillSwitch killSwitch) : DelegatingChatClient(inner)
{
    // [start:killswitch-client]
    public override Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        CancellationToken cancellationToken = default) =>
        killSwitch.IsEngaged
            ? throw new AgentDisabledException()
            : base.GetResponseAsync(messages, options, cancellationToken);

    public override IAsyncEnumerable<ChatResponseUpdate>
        GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null,
        CancellationToken cancellationToken = default) =>
        killSwitch.IsEngaged
            ? throw new AgentDisabledException()
            : base.GetStreamingResponseAsync(messages, options,
                cancellationToken);
    // [end:killswitch-client]
}
