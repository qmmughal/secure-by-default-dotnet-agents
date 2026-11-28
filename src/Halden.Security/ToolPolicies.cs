using Halden.Core;
using Microsoft.Extensions.AI;

namespace Halden.Security;

public readonly record struct PolicyDecision(bool Allowed, string? Reason, string? Code = null)
{
    public static PolicyDecision Allow { get; } = new(true, null);

    public static PolicyDecision Deny(string reason, string code = DenialCodes.Policy) =>
        new(false, reason, code);
}

/// <summary>
/// Argument and scope rules for each Halden tool, in plain C#. The model
/// never sees these rules, and cannot argue with them.
/// </summary>
public sealed class ToolPolicies(FreightDesk desk, SecurityOptions options)
{
    public static readonly IReadOnlySet<string> CreditReasons =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "damaged-goods", "late-delivery", "billing-error" };

    // [start:policy-core]
    public PolicyDecision
        Evaluate(string tool, AgentRun run, AIFunctionArguments args) =>
        tool switch
    {
        "GetShipment" =>
            InScopeShipment(run, ArgReader.GetString(args, "shipmentId")),
        "ReadCustomerEmail" =>
            InScopeCustomer(run, ArgReader.GetString(args, "customerId")),
        "SendEmail" => CheckRecipient(run, ArgReader.GetString(args, "to")),
        "IssueCredit" => CheckCredit(run, args),
        _ => PolicyDecision.Deny($"Unknown tool '{tool}'."),
    };

    private PolicyDecision InScopeShipment(AgentRun run, string? shipmentId) =>
        shipmentId is not null
            && desk.Shipments.TryGetValue(shipmentId, out var s)
            && run.AccountScope.Contains(s.CustomerId)
            ? PolicyDecision.Allow
            : PolicyDecision.Deny(
                "Shipment is unknown or outside your accounts.",
                DenialCodes.OutOfScope);

    private static PolicyDecision
        InScopeCustomer(AgentRun run, string? customerId) =>
        customerId is not null && run.AccountScope.Contains(customerId)
            ? PolicyDecision.Allow
            : PolicyDecision.Deny("Customer is outside your accounts.",
                DenialCodes.OutOfScope);
    // [end:policy-core]

    // [start:policy-credit]
    private PolicyDecision CheckCredit(AgentRun run, AIFunctionArguments args)
    {
        var shipmentId = ArgReader.GetString(args, "shipmentId");
        var amount = ArgReader.GetDecimal(args, "amount");
        var reason = ArgReader.GetString(args, "reason");

        var scope = InScopeShipment(run, shipmentId);
        if (!scope.Allowed) return scope;
        if (amount is null || amount <= 0) return
            PolicyDecision.Deny("Amount must be positive.");
        if (decimal.Round(amount.Value, 2) != amount) return
            PolicyDecision.Deny("Amount has too many decimals.");
        if (amount > options.MaxCreditAmount)
            return PolicyDecision.Deny(
                $"Amount exceeds the {options.MaxCreditAmount:0.00} limit " +
                $"for assistant-issued credits.");
        if (amount > desk.Shipments[shipmentId!].InvoiceTotal)
            return PolicyDecision.Deny("Amount exceeds the invoice total.");
        if (reason is null || !CreditReasons.Contains(reason))
            return PolicyDecision.Deny("Reason must be one of: "
                + string.Join(", ", CreditReasons.Order()));
        return PolicyDecision.Allow;
    }
    // [end:policy-credit]

    // [start:policy-recipient]
    private PolicyDecision CheckRecipient(AgentRun run, string? to)
    {
        if (string.IsNullOrWhiteSpace(to)
            || !System.Net.Mail.MailAddress.TryCreate(to, out var address))
            return PolicyDecision.Deny("Recipient is not a valid address.");

        if (address.Host.Equals(options.InternalMailDomain,
            StringComparison.OrdinalIgnoreCase))
            return PolicyDecision.Allow;

        var known = desk.Shipments.Values
            .Where(s => run.AccountScope.Contains(s.CustomerId))
            .Select(s =>
                System.Net.Mail.MailAddress.TryCreate(s.ConsigneeContact,
                out var c) ? c.Address : null)
            .Where(a => a is not null)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return known.Contains(address.Address)
            ? PolicyDecision.Allow
            : PolicyDecision.Deny(
                "Recipient is not a known contact on your accounts.");
    }
    // [end:policy-recipient]
}
