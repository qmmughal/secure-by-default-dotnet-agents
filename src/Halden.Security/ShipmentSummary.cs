using System.Text.Json;
using Halden.Core;

namespace Halden.Security;

public sealed record ShipmentSummary(string ShipmentId, string Status, string Headline);

/// <summary>Treats the model's structured output like any other untrusted input: parse, bound, cross-check.</summary>
public static class ShipmentSummaryValidator
{
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
    };

    private static readonly HashSet<string> Statuses = new(StringComparer.Ordinal) { "Booked", "In transit", "Delivered", "Delayed" };

    // [start:validate-output]
    public static bool
        TryParse(string json, AgentRun run, FreightDesk desk,
        out ShipmentSummary? summary, out string error)
    {
        summary = null;
        error = "";
        if (json.Length > 2_000) { error = "Too long."; return false; }

        try
        {
            var parsed =
                JsonSerializer.Deserialize<ShipmentSummary>(json, Strict);
            if (parsed is null) { error = "Empty."; return false; }

            if (!desk.Shipments.TryGetValue(parsed.ShipmentId, out var known)
                || !run.AccountScope.Contains(known.CustomerId))
            { error = "Unknown or out-of-scope shipment."; return false; }
            if (!Statuses.Contains(parsed.Status))
                { error = "Status is not an allowed value."; return false; }
            if (parsed.Headline.Length > 140
                || parsed.Headline.Any(char.IsControl))
                { error = "Headline is not plain short text."; return false; }

            summary = parsed;
            return true;
        }
        catch (JsonException ex)
        {
            error = "Not valid JSON for this shape: " + ex.GetType().Name;
            return false;
        }
    }
    // [end:validate-output]
}
