using Halden.Core;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;

namespace Halden.Web;

public static class Policies
{
    public const string ShipmentOwner = "ShipmentOwner";
}

/// <summary>Resource-based authorization: the decision depends on the shipment, not just on the user.</summary>
public sealed class ShipmentOwnerHandler : AuthorizationHandler<OperationAuthorizationRequirement, Shipment>
{
    // [start:owner-handler]
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
            OperationAuthorizationRequirement requirement, Shipment shipment)
    {
        var accounts = context.User.FindAll("accounts")
            .SelectMany(c =>
                c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (accounts.Contains(shipment.CustomerId,
            StringComparer.OrdinalIgnoreCase))
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
    // [end:owner-handler]
}

public static class ShipmentOperations
{
    public static OperationAuthorizationRequirement Read { get; } = new() { Name = nameof(Read) };
}
