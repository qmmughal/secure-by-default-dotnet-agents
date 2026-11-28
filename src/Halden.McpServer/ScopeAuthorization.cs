using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

namespace Halden.McpServer;

public sealed class ScopeRequirement(string scope)
    : IAuthorizationRequirement
{
    public string Scope { get; } = scope;
}

/// <summary>Succeeds when the access token's "scp" or "scope" claim
/// (space-separated) contains the scope.</summary>
public sealed class ScopeHandler : AuthorizationHandler<ScopeRequirement>
{
    protected override Task
        HandleRequirementAsync(AuthorizationHandlerContext context,
        ScopeRequirement requirement)
    {
        var granted =
            context.User.FindAll("scp")
            .Concat(context.User.FindAll("scope"))
            .SelectMany(c =>
                c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (granted.Contains(requirement.Scope, StringComparer.Ordinal))
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

public static class UserExtensions
{
    public static string Subject(this ClaimsPrincipal user) =>
        user.FindFirstValue("sub") ?? "anonymous";

    public static IEnumerable<string> Accounts(this ClaimsPrincipal user) =>
        user.FindAll("accounts")
            .SelectMany(c =>
            c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries));
}
