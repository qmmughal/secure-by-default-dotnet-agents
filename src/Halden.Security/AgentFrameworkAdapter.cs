using Halden.Core;
using Microsoft.Agents.AI;
using Microsoft.Extensions.AI;

namespace Halden.Security;

/// <summary>
/// The same controls, hosted in Microsoft Agent Framework. The tools are
/// already wrapped (<see cref="SecuredToolCatalog"/>); the middleware below
/// is a second, framework-level checkpoint that sees every function call
/// before it reaches the wrapped tool.
/// </summary>
public static class AgentFrameworkAdapter
{
    // [start:maf-agent]
    public static AIAgent Build(
        IChatClient model, FreightDesk desk, AgentRun run,
            SecurityOptions options, IAuditSink audit,
        IReadOnlySet<string> blockedTools)
    {
        var tools =
            SecuredToolCatalog.Create(desk, run, options, audit,
            TimeProvider.System).Cast<AITool>().ToList();

        return model
            .AsAIAgent(instructions: SecuredAgent.SystemPrompt,
                name: "halden-desk", tools: tools)
            .AsBuilder()
            .Use(async (agent, context, next, ct) =>
            {
                // Runs for every tool call the agent makes, before the
                // tool's own wrappers.
                if (blockedTools.Contains(context.Function.Name))
                    return new
                        ToolDenial(DenialCodes.Blocked,
                        $"{context.Function.Name} is blocked for this agent.");
                return await next(context, ct);
            })
            .Build();
    }
    // [end:maf-agent]
}
