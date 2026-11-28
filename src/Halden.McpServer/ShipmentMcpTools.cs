using System.ComponentModel;
using System.Text.Json;
using Halden.Core;
using Halden.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.AI;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Halden.McpServer;

/// <summary>
/// Tools exposed over MCP. Each tool re-checks scope and ownership itself:
/// the server cannot assume that any client, or any model behind a client,
/// is well behaved.
/// </summary>
[McpServerToolType]
public sealed class ShipmentMcpTools(FreightDesk desk, IHttpContextAccessor http)
{
    private const string NotFound = "Shipment not found.";

    private AgentRun Caller()
    {
        var user = http.HttpContext?.User ?? throw new McpException("Not authenticated.");
        return new AgentRun(user.Subject(), user.Accounts());
    }

    // [start:mcp-tools]
    [McpServerTool(Name = "get_shipment", ReadOnly = true, Destructive = false)]
    [Description(
        "Gets one shipment record that belongs to one of the caller's accounts.")]
    [Authorize(Policy = Scopes.ShipmentsRead)]
    public string
        GetShipment(
        [Description("Shipment id, for example HF-2041.")] string shipmentId)
    {
        var decision = new ToolPolicies(desk, new SecurityOptions())
            .Evaluate("GetShipment", Caller(),
                new AIFunctionArguments { ["shipmentId"] = shipmentId });

        // The same message for "unknown" and "not yours" so ids cannot be
        // probed.
        if (!decision.Allowed) throw new McpException(NotFound);
        return JsonSerializer.Serialize(desk.Shipments[shipmentId]);
    }

    [McpServerTool(Name = "issue_credit", ReadOnly = false, Destructive = true)]
    [Description(
        "Issues a small credit note against one of the caller's shipments. " +
        "Limits apply.")]
    [Authorize(Policy = Scopes.CreditsWrite)]
    public string IssueCredit(string shipmentId, decimal amount, string reason)
    {
        var args =
            new AIFunctionArguments
            { ["shipmentId"] = shipmentId, ["amount"] = amount,
            ["reason"] = reason };
        var decision =
            new ToolPolicies(desk, new SecurityOptions())
            .Evaluate("IssueCredit", Caller(), args);
        if (!decision.Allowed) throw new
            McpException(decision.Reason ?? "Refused.");

        new HaldenTools(desk).IssueCredit(shipmentId, amount, reason);
        return $"Credit of {amount:0.00} issued on {shipmentId}.";
    }
    // [end:mcp-tools]
}
