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
        options.DefaultAuthenticateScheme =
            JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme =
            McpAuthenticationDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        // keys come from the issuer's published metadata
        options.Authority = settings.Issuer;
        // keep "sub", "scp" and friends as issued
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = settings.Issuer,
            ValidateAudience = true,
            // the token must be minted for THIS server
            ValidAudience = settings.Resource,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidAlgorithms =
                [SecurityAlgorithms.RsaSha256,
                SecurityAlgorithms.EcdsaSha256],
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "sub",
        };
    })
    .AddMcp(options =>
    {
        // Served at /.well-known/oauth-protected-resource/mcp and
        // advertised in the 401 challenge.
        options.ResourceMetadata = new ProtectedResourceMetadata
        {
            Resource = settings.Resource,
            AuthorizationServers = { settings.Issuer },
            ScopesSupported = { Scopes.ShipmentsRead, Scopes.CreditsWrite },
        };
    });

builder.Services.AddAuthorization(options =>
{
    foreach (
        var scope in new[] { Scopes.ShipmentsRead, Scopes.CreditsWrite })
        options.AddPolicy(scope,
            p => p.RequireAuthenticatedUser()
            .AddRequirements(new ScopeRequirement(scope)));
});
builder.Services.AddSingleton<IAuthorizationHandler, ScopeHandler>();
// [end:mcp-auth]

// [start:mcp-ratelimit]
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("per-subject", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.User.FindFirst("sub")?.Value
                ?? httpContext.Connection.RemoteIpAddress?.ToString()
                ?? "unknown",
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
    // no session state to hijack or exhaust
    .WithHttpTransport(o => o.Stateless = true)
    // honour [Authorize] on tools
    .AddAuthorizationFilters()
    .WithRequestFilters(filters =>
        filters.AddCallToolFilter(next => async (context, ct) =>
    {
        var http =
            context.Services!.GetRequiredService<IHttpContextAccessor>()
            .HttpContext;
        var audit = context.Services!.GetRequiredService<IAuditSink>();
        string Who() => http?.User.Subject() ?? "anonymous";
        // The W3C trace id, so these lines join the agent's audit lines and
        // the traces.
        var traceId =
            System.Diagnostics.Activity.Current?.TraceId.ToHexString()
            ?? http?.TraceIdentifier ?? "-";
        void Record(Decision d, string? reason) =>
            audit.Record(new AuditEvent(DateTimeOffset.UtcNow,
            traceId, Who(), context.Params!.Name, "", d, reason, false,
                null));
        try
        {
            var result = await next(context, ct);
            Record(result.IsError == true ? Decision.Denied
                : Decision.Allowed, null);
            return result;
        }
        // refusals thrown by tools: policy said no
        catch (McpException ex)
        {
            Record(Decision.Denied, ex.Message);
            throw;
        }
        catch (Exception ex)
        {
            // the type, never the message
            Record(Decision.Failed, ex.GetType().Name);
            throw;
        }
    }))
    .WithTools<ShipmentMcpTools>();
// [end:mcp-server]

var app = builder.Build();

// [start:mcp-origin]
app.Use(async (context, next) =>
{
    // Browsers always send Origin. A non-browser client does not. Reject
    // unknown browser origins (DNS rebinding and cross-site requests
    // against a locally reachable server).
    var origin = context.Request.Headers.Origin.ToString();
    if (origin.Length > 0
        && !settings.AllowedOrigins.Contains(origin,
        StringComparer.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }

    await next();
});
// [end:mcp-origin]

// [start:mcp-pipeline]
app.Use(async (context, next) =>
{
    await next();
    // Refusals before any tool runs are still events worth seeing.
    if (context.Response.StatusCode is 401 or 403 or 429)
        context.RequestServices.GetRequiredService<IAuditSink>()
            .Record(new AuditEvent(
            DateTimeOffset.UtcNow,
            System.Diagnostics.Activity.Current?.TraceId.ToHexString()
                ?? context.TraceIdentifier,
            context.User.Subject(), "(http)", context.Request.Path,
                Decision.Denied,
            $"HTTP {context.Response.StatusCode}", false, null));
});
app.UseAuthentication();      // who is calling (no decision yet)
// before authorization, so anonymous floods are limited too
app.UseRateLimiter();
app.UseScopeChallenge(settings);
app.UseAuthorization();       // 401 for missing or invalid tokens
// [end:mcp-pipeline]

app.MapMcp("/mcp").RequireAuthorization().RequireRateLimiting("per-subject");

app.Run();

public partial class Program;
