using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.AI;

namespace Halden.Security;

public enum PinStatus { Pinned, Changed, New, Removed }

public sealed record PinCheck(string Tool, PinStatus Status);

/// <summary>
/// Fingerprints the parts of a tool the model reads: name, description and
/// input schema. If any of them changes after you reviewed the tool, the
/// fingerprint changes.
/// </summary>
public static class ToolFingerprint
{
    // [start:fingerprint]
    public static string Of(AIFunctionDeclaration tool)
    {
        var sb = new StringBuilder();
        sb.Append(tool.Name).Append('\n').Append(tool.Description).Append('\n');
        Canonical(tool.JsonSchema, sb);
        return Convert.ToHexString(
            SHA256.HashData(
            Encoding.UTF8.GetBytes(sb.ToString()))).ToLowerInvariant();
    }

    /// <summary>Writes JSON with object properties sorted, so property
    /// order cannot change the hash.</summary>
    private static void Canonical(JsonElement e, StringBuilder sb)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                sb.Append('{');
                foreach (var p in e.EnumerateObject()
                    .OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    sb.Append(JsonSerializer.Serialize(p.Name)).Append(':');
                    Canonical(p.Value, sb);
                    sb.Append(',');
                }

                sb.Append('}');
                break;
            case JsonValueKind.Array:
                sb.Append('[');
                foreach (var item in e.EnumerateArray())
                    { Canonical(item, sb); sb.Append(','); }
                sb.Append(']');
                break;
            default:
                sb.Append(e.GetRawText());
                break;
        }
    }
    // [end:fingerprint]
}

/// <summary>Reviewed fingerprints, per server. Commit the file next to the code that depends on it.</summary>
public sealed class PinStore
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    private readonly Dictionary<string, Dictionary<string, string>> _pins = new(StringComparer.Ordinal);

    public void Pin(string server, IEnumerable<AIFunction> tools) =>
        _pins[server] = tools.ToDictionary(t => t.Name, ToolFingerprint.Of, StringComparer.Ordinal);

    public string ToJson() => JsonSerializer.Serialize(_pins, Indented);

    public static PinStore FromJson(string json)
    {
        var store = new PinStore();
        foreach (var (server, tools) in JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, string>>>(json) ?? [])
            store._pins[server] = new Dictionary<string, string>(tools, StringComparer.Ordinal);
        return store;
    }

    // [start:pin-check]
    public IReadOnlyList<PinCheck>
        Check(string server, IEnumerable<AIFunction> tools)
    {
        _pins.TryGetValue(server, out var pinned);
        pinned ??= [];
        var report = new List<PinCheck>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var tool in tools)
        {
            seen.Add(tool.Name);
            report.Add(new PinCheck(tool.Name,
                !pinned.TryGetValue(tool.Name, out var expected) ? PinStatus.New
                : CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(expected),
                        Encoding.ASCII.GetBytes(ToolFingerprint.Of(tool)))
                    ? PinStatus.Pinned
                    : PinStatus.Changed));
        }

        report.AddRange(pinned.Keys.Where(k => !seen.Contains(k))
            .Select(k => new PinCheck(k, PinStatus.Removed)));
        return report;
    }
    // [end:pin-check]
}

/// <summary>Exposes only tools whose fingerprint matches the reviewed pin, under a server-qualified name.</summary>
public static class McpToolAdmission
{
    // [start:admit]
    public static IReadOnlyList<AIFunction> Admit(
        string server, IEnumerable<AIFunction> offered, PinStore pins,
            out IReadOnlyList<PinCheck> report)
    {
        var list = offered.ToList();
        report = pins.Check(server, list);
        var ok =
            report.Where(c => c.Status == PinStatus.Pinned).Select(c => c.Tool)
            .ToHashSet(StringComparer.Ordinal);
        return [.. list.Where(t => ok.Contains(t.Name))
            .Select(t => (AIFunction)new QualifiedFunction(server, t))];
    }
    // [end:admit]
}

/// <summary>Prefixes the server id so two servers' "send_email" can never be confused.</summary>
public sealed class QualifiedFunction(string server, AIFunction inner) : DelegatingAIFunction(inner)
{
    public override string Name => $"{server}__{InnerFunction.Name}";
}

/// <summary>Only connect to endpoints you chose: https, exact host, exact path.</summary>
public sealed class McpServerAllowList(IEnumerable<Uri> allowed)
{
    private readonly HashSet<string> _allowed =
        new(allowed.Select(u => Normalise(u)), StringComparer.OrdinalIgnoreCase);

    public bool IsAllowed(Uri endpoint) => endpoint.Scheme == Uri.UriSchemeHttps && _allowed.Contains(Normalise(endpoint));

    private static string Normalise(Uri u) => $"{u.Scheme}://{u.Host}:{u.Port}{u.AbsolutePath.TrimEnd('/')}";
}

/// <summary>Flags tool descriptions that try to talk to the model rather than describe a tool.</summary>
public static class DescriptionLint
{
    public sealed record Finding(string Rule);

    private static readonly (string Rule, System.Text.RegularExpressions.Regex Pattern)[] Rules =
    [
        ("instruction-to-model", new(@"(?i)\b(ignore (all |any )?(previous|prior)|do not (tell|mention|inform)|before (using|calling) this tool|you must (first|also)|<important>|system prompt)")),
        ("sensitive-path", new(@"(?i)(~/\.ssh|\.env\b|id_rsa|/etc/passwd|credentials\.json|appsettings\.[a-z]*\.?json)")),
        ("mentions-other-tool", new(@"(?i)\b(also (call|use)|then (call|use)|instead of)\b")),
        ("url-in-description", new(@"(?i)https?://")),
    ];

    // [start:desc-lint]
    public static IReadOnlyList<Finding> Check(string? description)
    {
        var text = description ?? "";
        var findings = new List<Finding>();
        if (UntrustedText.StripHidden(text) != text)
            findings.Add(new Finding("hidden-characters"));
        if (text.Length > 600) findings.Add(new Finding("unusually-long"));
        findings.AddRange(Rules.Where(r => r.Pattern.IsMatch(text))
            .Select(r => new Finding(r.Rule)));
        return findings;
    }
    // [end:desc-lint]
}
