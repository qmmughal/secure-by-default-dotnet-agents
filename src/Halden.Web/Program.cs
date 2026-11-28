using Halden.Core;
using Halden.Web;
using Halden.Web.Components;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton(new FreightDesk());
builder.Services.AddRazorComponents();
builder.Services.AddCascadingAuthenticationState();

// [start:web-auth]
builder.Services.AddAuthentication(
    CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.Name = "__Host-halden";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = false;
    });

builder.Services.AddAuthorizationBuilder()
    // secure by default
    .SetFallbackPolicy(new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser().Build());
builder.Services.AddSingleton<IAuthorizationHandler,
    ShipmentOwnerHandler>();
// [end:web-auth]

// [start:web-cors]
builder.Services.AddCors(options =>
    options.AddPolicy("desk", policy => policy
    .WithOrigins("https://desk.halden.example")
    .WithMethods("GET")
    .WithHeaders("Content-Type")));
// [end:web-cors]

var app = builder.Build();

// [start:web-headers]
app.Use(async (context, next) =>
{
    var h = context.Response.Headers;
    h["Content-Security-Policy"] =
        "default-src 'self'; img-src 'self'; object-src 'none'; base-uri " +
            "'none'; form-action 'self'; frame-ancestors 'none'";
    h["X-Content-Type-Options"] = "nosniff";
    h["Referrer-Policy"] = "no-referrer";
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});
// [end:web-headers]

app.UseAuthentication();
app.UseCors();
app.UseAuthorization();
app.UseAntiforgery();

// [start:web-api]
app.MapGet("/api/shipments/{id}",
    async (string id, FreightDesk desk, IAuthorizationService authz,
    HttpContext http) =>
{
    if (!desk.Shipments.TryGetValue(id, out var shipment)) return
        Results.NotFound();
    var result =
        await authz.AuthorizeAsync(http.User, shipment,
        ShipmentOperations.Read);
    // not "403": do not confirm it exists
    return result.Succeeded ? Results.Ok(shipment) : Results.NotFound();
}).RequireCors("desk");
// [end:web-api]

// [start:web-form]
app.MapGet("/desk/form", (HttpContext http, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(http);
    return Results.Content(
        $"<form method=\"post\" action=\"/desk/note\"><input " +
            $"type=\"hidden\" name=\"{tokens.FormFieldName}\" " +
            $"value=\"{tokens.RequestToken}\" />" +
        "<input name=\"note\" /><button>Save</button></form>", "text/html");
});

// Minimal APIs validate the antiforgery token for form-bound endpoints once
// UseAntiforgery() is in the pipeline.
app.MapPost("/desk/note",
    ([FromForm] string note) => Results.Ok(new { saved = note.Length }));
// [end:web-form]

// [start:web-securitytxt]
// A fixed date that a person chose and must renew. A date computed per
// request would never expire, which defeats the point of the field (RFC
// 9116). A test fails 30 days before it lapses.
app.MapGet("/.well-known/security.txt", () => Results.Text(
    "Contact: mailto:security@halden.example\n" +
    $"Expires: {SecurityTxt.Expires}\n" +
    "Preferred-Languages: en\n" +
    "Canonical: https://halden.example/.well-known/security.txt\n",
        "text/plain")).AllowAnonymous();
// [end:web-securitytxt]

app.MapRazorComponents<App>();
app.Run();

public partial class Program;
