using System.Reflection;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using ModelContextProtocol.Server;

namespace Halden.McpServer;

/// <summary>
/// Turns "token lacks the scope for this tool" into the HTTP answer the MCP
/// authorization spec asks for: 403 with <c>WWW-Authenticate: Bearer
/// error="insufficient_scope"</c>, the scope needed, and the resource
/// metadata URL, so a client can run a step-up authorization. The tool's
/// own [Authorize] filter stays the authority; this only improves the
/// answer.
/// </summary>
public static class ScopeChallenge
{
    /// <summary>Tool name to required scope, read from the same [Authorize] attributes the SDK enforces.</summary>
    public static IReadOnlyDictionary<string, string> RequiredScopes { get; } =
        typeof(ShipmentMcpTools).GetMethods()
            .Select(m => (Tool: m.GetCustomAttribute<McpServerToolAttribute>()?.Name,
                          Scope: m.GetCustomAttribute<AuthorizeAttribute>()?.Policy))
            .Where(x => x.Tool is not null && x.Scope is not null)
            .ToDictionary(x => x.Tool!, x => x.Scope!, StringComparer.Ordinal);

    /// <summary>RFC 9728: the metadata URL is the resource's origin + well-known prefix + its path.</summary>
    public static string MetadataUrl(string resource)
    {
        var uri = new Uri(resource);
        return $"{uri.GetLeftPart(UriPartial.Authority)}/.well-known/oauth-protected-resource{uri.AbsolutePath.TrimEnd('/')}";
    }

    // [start:mcp-step-up]
    public static IApplicationBuilder
        UseScopeChallenge(this IApplicationBuilder app, McpSettings settings) =>
        app.Use(async (context, next) =>
        {
            if (context.User.Identity?.IsAuthenticated != true
                || !HttpMethods.IsPost(context.Request.Method))
            {
                await next();
                return;
            }

            var (method, tool) = await ReadCallAsync(context.Request);

            // The spec requires Mcp-Name to match the body. A mismatch is
            // refused, not guessed at.
            var header =
                DecodeHeader(context.Request.Headers["Mcp-Name"].ToString());
            if (method == "tools/call" && header.Length > 0 && header != tool)
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            if (method == "tools/call" && tool is not null
                && RequiredScopes.TryGetValue(tool, out var scope)
                    && !Granted(context).Contains(scope))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                var metadata = MetadataUrl(settings.Resource);
                context.Response.Headers.WWWAuthenticate =
                    "Bearer error=\"insufficient_scope\", " +
                    $"scope=\"{scope}\", " +
                    $"resource_metadata=\"{metadata}\", " +
                    $"error_description=\"{tool} requires {scope}\"";
                return;
            }

            await next();
        });
    // [end:mcp-step-up]

    private static HashSet<string> Granted(HttpContext context) =>
        [.. context.User.FindAll("scp").Concat(context.User.FindAll("scope"))
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))];

    private static async Task<(string? Method, string? Tool)> ReadCallAsync(HttpRequest request)
    {
        request.EnableBuffering();
        try
        {
            using var doc = await JsonDocument.ParseAsync(request.Body, cancellationToken: request.HttpContext.RequestAborted);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return (null, null);
            var method = root.TryGetProperty("method", out var m) && m.ValueKind == JsonValueKind.String ? m.GetString() : null;
            var tool = root.TryGetProperty("params", out var p) && p.ValueKind == JsonValueKind.Object
                       && p.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
            return (method, tool);
        }
        catch (JsonException)
        {
            return (null, null);   // not ours to judge; the MCP endpoint will reject it
        }
        finally
        {
            request.Body.Position = 0;
        }
    }

    private static string DecodeHeader(string value)
    {
        const string prefix = "=?base64?", suffix = "?=";
        if (!value.StartsWith(prefix, StringComparison.Ordinal) || !value.EndsWith(suffix, StringComparison.Ordinal))
            return value;
        try { return Encoding.UTF8.GetString(Convert.FromBase64String(value[prefix.Length..^suffix.Length])); }
        catch (FormatException) { return "\u0000invalid"; }
    }
}
