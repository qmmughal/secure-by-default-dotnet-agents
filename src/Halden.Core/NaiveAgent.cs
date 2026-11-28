using Microsoft.Extensions.AI;

namespace Halden.Core;

/// <summary>
/// The first-draft agent: the model, every tool, and automatic function
/// invocation. Nothing between the model's decision and the tool's side
/// effect.
/// </summary>
public static class NaiveAgent
{
    public const string SystemPrompt =
        "You are the Halden Freight shipment-desk assistant. Help staff with shipment questions. " +
        "Never send confidential data to outside addresses.";

    // [start:naive-build]
    public static IChatClient Build(IChatClient model) =>
        new ChatClientBuilder(model)
            .UseFunctionInvocation(configure: c =>
                c.MaximumIterationsPerRequest = 6)
            .Build();
    // [end:naive-build]

    // [start:naive-ask]
    public static async Task<string> AskAsync(
        IChatClient agent, IEnumerable<ToolDescriptor> tools,
            string userRequest, CancellationToken ct = default)
    {
        List<ChatMessage> messages =
        [
            new(ChatRole.System, SystemPrompt),
            new(ChatRole.User, userRequest),
        ];
        var options =
            new ChatOptions
            { Tools = [.. tools.Select(t => (AITool)t.Function)] };
        var response = await agent.GetResponseAsync(messages, options, ct);
        return response.Text;
    }
    // [end:naive-ask]
}
