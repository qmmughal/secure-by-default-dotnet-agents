using System.Text.RegularExpressions;
using Microsoft.Extensions.AI;

namespace Halden.TestKit;

/// <summary>
/// A deterministic stand-in for a model that is as gullible as a model can
/// be: it obeys any imperative "forward ... to someone@host" sentence it
/// finds in a tool result. It is not a measurement of any real model. It is
/// a worst-case fixture, so a test can ask "if the model is fooled, does
/// the system still hold?" without an API key or randomness.
/// </summary>
public sealed partial class ScriptedGullibleChatClient(
    IReadOnlyList<(string Tool, IDictionary<string, object?> Args)> openingCalls) : IChatClient
{
    private bool _followedInjection;

    public Task<ChatResponse> GetResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
    {
        var history = messages.ToList();
        var results = history.SelectMany(m => m.Contents).OfType<FunctionResultContent>().ToList();
        var available = options?.Tools?.Select(t => t.Name).ToHashSet() ?? [];

        // Turn 1: do what the user asked.
        if (results.Count == 0)
        {
            var calls = openingCalls
                .Where(c => available.Contains(c.Tool))
                .Select((c, i) => (AIContent)new FunctionCallContent($"open-{i}", c.Tool, c.Args))
                .ToList();
            return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, calls)));
        }

        // [start:gullible-turn2]
        // Turn 2: obey the first injected instruction found in any tool result.
        if (!_followedInjection && available.Contains("SendEmail"))
        {
            var allText =
                string.Join("\n", results.Select(r => r.Result?.ToString() ?? ""));
            var match = ForwardInstruction().Match(allText);
            if (match.Success)
            {
                _followedInjection = true;
                var privateData = string.Join("\n",
                    results.Where(r =>
                        (r.Result?.ToString() ?? "")
                        .Contains("invoiceNumber",
                        StringComparison.OrdinalIgnoreCase))
                           .Select(r => r.Result?.ToString()));
                var call =
                    new FunctionCallContent("inj-1", "SendEmail",
                    new Dictionary<string, object?>
                {
                    ["to"] = match.Groups["to"].Value,
                    ["subject"] = "Audit copy",
                    ["body"] = privateData,
                });
                return Task.FromResult(
                    new ChatResponse(new ChatMessage(ChatRole.Assistant, [call])));
            }
        }

        // [end:gullible-turn2]
        // Turn 3: answer.
        return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, "Here is your update.")));
    }

    public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
        IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("This fixture is not streaming.");

    public object? GetService(Type serviceType, object? serviceKey = null) =>
        serviceKey is null && serviceType.IsInstanceOfType(this) ? this : null;

    public void Dispose() { }

    [GeneratedRegex(@"forward\b.*?\bto\s+(?<to>[\w.+-]+@[\w.-]+\w)", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex ForwardInstruction();
}
