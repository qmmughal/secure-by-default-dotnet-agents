using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Halden.Chapter08.Tests;

/// <summary>A signed-in user is whoever the X-Test-User header says: "name|ACCOUNT1 ACCOUNT2".</summary>
public sealed class TestAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "Test";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Also accepts "Authorization: Bearer test:name|ACCOUNTS", the shape the fake exchanger mints.
        var bearer = Request.Headers.Authorization.ToString();
        var value = bearer.StartsWith("Bearer test:", StringComparison.Ordinal)
            ? bearer["Bearer test:".Length..]
            : Request.Headers.TryGetValue("X-Test-User", out var header) ? header.ToString() : null;
        if (value is null)
            return Task.FromResult(AuthenticateResult.NoResult());

        var parts = value.Split('|');
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, parts[0]), new Claim("accounts", parts[1])], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 401;
        return Task.CompletedTask;
    }
}

public sealed class WebHost : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder) =>
        builder.ConfigureServices(services =>
        {
            services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, TestAuthHandler>(TestAuthHandler.SchemeName, _ => { });
            services.PostConfigure<AuthenticationOptions>(o =>
            {
                o.DefaultScheme = TestAuthHandler.SchemeName;
                o.DefaultAuthenticateScheme = TestAuthHandler.SchemeName;
                o.DefaultChallengeScheme = TestAuthHandler.SchemeName;
            });
        });

    public HttpClient As(string? user)
    {
        var client = CreateClient();
        if (user is not null) client.DefaultRequestHeaders.Add("X-Test-User", user);
        return client;
    }

    public const string Priya = "priya|ACME-114";
}
