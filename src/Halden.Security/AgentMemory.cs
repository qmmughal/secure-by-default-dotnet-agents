using System.Security.Cryptography;
using System.Text;

namespace Halden.Security;

public sealed record MemoryEntry(string OwnerId, string Text, string Source, bool Untrusted, DateTimeOffset At);

// [start:agent-memory]
/// <summary>
/// Long-term memory that keeps two facts with every entry: whose it is, and
/// whether it was written by a run that had read untrusted content.
/// Recalling a tainted entry taints the new run, so an instruction planted
/// today cannot come back next week as "something the assistant remembers".
/// </summary>
public sealed class AgentMemory(TimeProvider clock, int maxChars = 2000)
{
    private readonly List<MemoryEntry> _entries = [];
    private readonly object _gate = new();

    public void Remember(AgentRun run, string text, string source)
    {
        lock (_gate)
            _entries.Add(
                new MemoryEntry(run.UserId, text, source, run.SawUntrusted,
                clock.GetUtcNow()));
    }

    public IReadOnlyList<string> Recall(AgentRun run)
    {
        List<MemoryEntry> mine;
        // never another user's
        lock (_gate) mine =
            [.. _entries.Where(e => e.OwnerId == run.UserId)];

        var recalled = new List<string>();
        foreach (var entry in mine)
        {
            if (!entry.Untrusted) { recalled.Add(entry.Text); continue; }
            // the taint comes back too
            run.MarkUntrusted($"memory:{entry.Source}");
            recalled.Add(
                UntrustedText.Envelope($"memory:{entry.Source}",
                entry.Text, maxChars));
        }

        return recalled;
    }
}
// [end:agent-memory]

public sealed record AgentMessage(string From, string To, string Body, DateTimeOffset ExpiresAt, string Signature);

public sealed class AgentMessageRejectedException(string reason) : Exception(reason);

// [start:agent-handoff]
/// <summary>
/// Messages between agents are signed (HMAC-SHA256), addressed to one
/// recipient, and short-lived. Even a valid message is treated as untrusted
/// on arrival: another model wrote it, and that model may have read
/// anything.
/// </summary>
public sealed class AgentMessenger(byte[] key, TimeProvider clock)
{
    public AgentMessage
        Send(string from, string to, string body, TimeSpan lifetime)
    {
        var expires = clock.GetUtcNow().Add(lifetime);
        return new
            AgentMessage(from, to, body, expires,
            Sign(from, to, body, expires));
    }

    public string Receive(AgentMessage message, string me, AgentRun run)
    {
        var expected =
            Convert.FromBase64String(
            Sign(message.From, message.To, message.Body,
            message.ExpiresAt));
        var actual =
            Convert.TryFromBase64String(message.Signature, new byte[32],
            out _)
            ? Convert.FromBase64String(message.Signature) : [];
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new AgentMessageRejectedException("Bad signature.");
        if (message.To != me) throw new
            AgentMessageRejectedException("Addressed to another agent.");
        if (clock.GetUtcNow() >= message.ExpiresAt) throw new
            AgentMessageRejectedException("Expired.");

        run.MarkUntrusted($"agent:{message.From}");
        return UntrustedText.Envelope($"agent:{message.From}",
            message.Body, 4000);
    }

    private string
        Sign(string from, string to, string body, DateTimeOffset expires)
    {
        // Length-prefixed fields, so "ab"+"c" and "a"+"bc" cannot produce
        // the same signature.
        var payload =
            string.Concat(
            new[] { from, to, body,
            expires.ToUnixTimeSeconds()
            .ToString(System.Globalization.CultureInfo.InvariantCulture) }
            .Select(f => $"{f.Length}:{f}"));
        return Convert.ToBase64String(
            HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload)));
    }
}
// [end:agent-handoff]
