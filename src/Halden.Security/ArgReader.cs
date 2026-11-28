using System.Text.Json;
using Microsoft.Extensions.AI;

namespace Halden.Security;

/// <summary>
/// Reads tool arguments whether they arrive as JSON from a model or as CLR
/// values from a test. Always treat the result as attacker-influenced.
/// </summary>
public static class ArgReader
{
    public static string? GetString(AIFunctionArguments args, string name) =>
        args.TryGetValue(name, out var v) ? v switch
        {
            null => null,
            string s => s,
            JsonElement { ValueKind: JsonValueKind.String } e => e.GetString(),
            JsonElement e => e.ToString(),
            _ => v.ToString(),
        } : null;

    public static decimal? GetDecimal(AIFunctionArguments args, string name)
    {
        if (!args.TryGetValue(name, out var v) || v is null) return null;
        return v switch
        {
            decimal d => d,
            int i => i,
            double dbl => (decimal)dbl,
            JsonElement { ValueKind: JsonValueKind.Number } e when e.TryGetDecimal(out var d) => d,
            JsonElement { ValueKind: JsonValueKind.String } e when decimal.TryParse(e.GetString(),
                System.Globalization.NumberStyles.Number, System.Globalization.CultureInfo.InvariantCulture, out var d) => d,
            string s when decimal.TryParse(s, System.Globalization.NumberStyles.Number,
                System.Globalization.CultureInfo.InvariantCulture, out var d) => d,
            _ => null,
        };
    }
}

/// <summary>Turns whatever a tool returned into the text a model (or a log) will see.</summary>
public static class ToolText
{
    public static string Of(object? result) => result switch
    {
        null => "",
        string s => s,
        JsonElement { ValueKind: JsonValueKind.String } e => e.GetString() ?? "",
        _ => JsonSerializer.Serialize(result, AIJsonUtilities.DefaultOptions),
    };
}
