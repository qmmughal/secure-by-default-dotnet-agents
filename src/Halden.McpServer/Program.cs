using System.Threading.RateLimiting;
using Halden.Core;
using Halden.McpServer;
using Halden.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using ModelContextProtocol.AspNetCore.Authentication;
using ModelContextProtocol;
using ModelContextProtocol.Authentication;

var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration.GetSection(McpSettings.Section).Get<McpSettings>() ?? new McpSettings();
builder.Services.AddSingleton(settings);
builder.Services.AddSingleton(new FreightDesk());
builder.Services.AddSingleton<IAuditSink, InMemoryAuditSink>();
builder.Services.AddHttpContextAccessor();

// [start:mcp-auth]
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = McpAuthenticationDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        options.Authority = settings.Issuer;            // keys come from the issuer's published metadata
        options.MapInboundClaims = false;               // keep "sub", "scp" and friends as issued
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = settings.Issuer,
            ValidateAudience = true,
            ValidAudience = settings.Resource,          // the token must be minted for THIS server
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha256],
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub",
        };
    })
    .AddMcp(options =>
    {
        // Served at /.well-known/oauth-protected-resource/mcp and advertised in the 401 challenge.
        options.ResourceMetadata = new ProtectedResourceMetadata
        {
            Resource = settings.Resource,
            AuthorizationServers = { settings.Issuer },
            ScopesSupported = { Scopes.ShipmentsRead, Scopes.CreditsWrite },
        };
    });

builder.Services.AddAuthorization(options =>
{
    foreach (var scope in new[] { Scopes.ShipmentsRead, Scopes.CreditsWrite })
        options.AddPolicy(scope, p => p.RequireAuthenticatedUser().AddRequirements(new ScopeRequirement(scope)));
});
builder.Services.AddSingleton<IAuthorizationHandler, ScopeHandler>();
// [end:mcp-auth]

// [start:mcp-ratelimit]
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("per-subject", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.User.FindFirst("sub")?.Value ?? httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = settings.PermitLimitPerMinute,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            }));
});
// [end:mcp-ratelimit]

// [start:mcp-server]
builder.Services
    .AddMcpServer()
    .WithHttpTransport(o => o.Stateless = true)         // no session state to hijack or exhaust
    .AddAuthorizationFilters()                          // honour [Authorize] on tools
    .WithRequestFilters(filters => filters.AddCallToolFilter(next => async (context, ct) =>
    {
        var http = context.Services!.GetRequiredService<IHttpContextAccessor>().HttpContext;
        var audit = context.Services!.GetRequiredService<IAuditSink>();
        string Who() => http?.User.Subject() ?? "anonymous";
        void Record(Decision d, string? reason) => audit.Record(new AuditEvent(DateTimeOffset.UtcNow,
            http?.TraceIdentifier ?? "-", Who(), context.Params!.Name, "", d, reason, false, null));
        try
        {
            var result = await next(context, ct);
            Record(result.IsError == true ? Decision.Denied : Decision.Allowed, null);
            return result;
        }
        catch (McpException ex)       // refusals thrown by tools: policy said no
        {
            Record(Decision.Denied, ex.Message);
            throw;
        }
        catch (Exception ex)
        {
            Record(Decision.Failed, ex.GetType().Name);   // the type, never the message
            throw;
        }
    }))
    .WithTools<ShipmentMcpTools>();
// [end:mcp-server]

var app = builder.Build();

// [start:mcp-origin]
app.Use(async (context, next) =>
{
    // Browsers always send Origin. A non-browser client does not. Reject unknown browser origins
    // (DNS rebinding and cross-site requests against a locally reachable server).
    var origin = context.Request.Headers.Origin.ToString();
    if (origin.Length > 0 && !settings.AllowedOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }

    await next();
});
// [end:mcp-origin]

app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

app.MapMcp("/mcp").RequireAuthorization().RequireRateLimiting("per-subject");

app.Run();

public partial class Program;
