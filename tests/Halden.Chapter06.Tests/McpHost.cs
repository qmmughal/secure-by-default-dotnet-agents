using System.Net.Http.Headers;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using ModelContextProtocol.Client;

namespace Halden.Chapter06.Tests;

/// <summary>Hosts the real MCP server in memory, with a test signing key standing in for the authorization server.</summary>
public sealed class McpHost : WebApplicationFactory<Program>
{
    public const string Resource = "http://localhost/mcp";
    public const string Issuer = "https://login.halden.example";

    private readonly int _permitLimit;
    private readonly SecurityKey? _extraKey;

    /// <param name="extraTrustedKey">An extra key the server will trust, to isolate one validation rule.</param>
    public McpHost(int permitLimit = 1000, SecurityKey? extraTrustedKey = null)
    {
        _permitLimit = permitLimit;
        _extraKey = extraTrustedKey;
    }

    public RsaSecurityKey SigningKey { get; } = new(RSA.Create(2048)) { KeyId = "test-key-1" };

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("Mcp:Resource", Resource);
        builder.UseSetting("Mcp:Issuer", Issuer);
        builder.UseSetting("Mcp:PermitLimitPerMinute", _permitLimit.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.ConfigureServices(services =>
            services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
            {
                var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
                configuration.SigningKeys.Add(SigningKey);
                if (_extraKey is not null) configuration.SigningKeys.Add(_extraKey);
                // Replace the metadata fetcher (built from Authority) so tests never touch the network.
                options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
            }));
    }

    // [start:mcp-test-token]
    public string Token(
        string subject = "priya", string scope = "halden.shipments.read",
            string accounts = "ACME-114",
        string audience = Resource, string issuer = Issuer,
            TimeSpan? lifetime = null, SecurityKey? key = null,
        string algorithm = SecurityAlgorithms.RsaSha256)
    {
        var now = DateTime.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            NotBefore = now.AddMinutes(-10),
            IssuedAt = now.AddMinutes(-10),
            Expires = now.Add(lifetime ?? TimeSpan.FromMinutes(5)),
            Claims = new Dictionary<string,
                object> { ["sub"] = subject, ["scp"] = scope,
                ["accounts"] = accounts },
            SigningCredentials =
                new SigningCredentials(key ?? SigningKey, algorithm),
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }
    // [end:mcp-test-token]

    public HttpClient Http(string? token = null)
    {
        var client = CreateClient();
        if (token is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    public async Task<McpClient> ConnectAsync(string token, CancellationToken ct)
    {
        var transport = new HttpClientTransport(new HttpClientTransportOptions { Endpoint = new Uri(Resource) }, Http(token), ownsHttpClient: true);
        return await McpClient.CreateAsync(transport, cancellationToken: ct);
    }
}
