namespace Halden.McpServer;

public sealed class McpSettings
{
    public const string Section = "Mcp";

    /// <summary>The canonical URL of this MCP endpoint. Tokens must be issued for exactly this audience.</summary>
    public string Resource { get; set; } = "https://mcp.halden.example/mcp";

    /// <summary>The authorization server that issues tokens for this resource (also the expected issuer).</summary>
    public string Issuer { get; set; } = "https://login.halden.example";

    public string[] AllowedOrigins { get; set; } = ["https://desk.halden.example"];

    public int PermitLimitPerMinute { get; set; } = 60;
}

public static class Scopes
{
    public const string ShipmentsRead = "halden.shipments.read";
    public const string CreditsWrite = "halden.credits.write";
}
