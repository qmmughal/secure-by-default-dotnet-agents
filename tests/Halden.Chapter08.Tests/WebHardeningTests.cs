using System.Net;
using System.Text.RegularExpressions;
using Halden.Web;
using Halden.Web.Components;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Halden.Chapter08.Tests;

public partial class WebHardeningTests
{
    // [start:ch08-idor-test]
    [Fact]
    public async Task The_api_shows_a_user_only_their_own_accounts_shipments()
    {
        using var host = new WebHost();
        var ct = TestContext.Current.CancellationToken;
        using var anonymous = host.As(null);
        using var priya = host.As(WebHost.Priya);

        var anon = await anonymous.GetAsync("/api/shipments/HF-2041", ct);
        var mine = await priya.GetAsync("/api/shipments/HF-2041", ct);
        var theirs = await priya.GetAsync("/api/shipments/HF-3190", ct);
        var missing = await priya.GetAsync("/api/shipments/HF-0000", ct);

        Assert.Equal(HttpStatusCode.Unauthorized, anon.StatusCode);
        Assert.Equal(HttpStatusCode.OK, mine.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, theirs.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(await theirs.Content.ReadAsStringAsync(ct),
            await missing.Content.ReadAsStringAsync(ct));
    }
    // [end:ch08-idor-test]

    // [start:ch08-page-test]
    [Fact]
    public async Task The_desk_page_requires_sign_in_and_encodes_model_output()
    {
        using var host = new WebHost();
        var ct = TestContext.Current.CancellationToken;

        var anon = await host.As(null).GetAsync("/desk", ct);
        var page = await host.As(WebHost.Priya).GetAsync("/desk", ct);
        var html = await page.Content.ReadAsStringAsync(ct);

        Assert.Equal(HttpStatusCode.Unauthorized, anon.StatusCode);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("Signed in as priya", html);
        Assert.DoesNotContain("<img src=x", html);
        Assert.Contains("&lt;img src=x", html);
    }

    [Fact]
    public async Task
        Markup_string_turns_model_output_into_live_html_and_the_safe_component_does_not()
    {
        const string poisoned = "Hello <img src=x onerror=alert(1)>";
        var safe = await RenderAsync<ReplyView>(poisoned);
        var unsafeHtml = await RenderAsync<UnsafeReplyView>(poisoned);

        Assert.DoesNotContain("<img", safe);
        Assert.Contains("&lt;img", safe);
        // the bug, demonstrated
        Assert.Contains("<img src=x onerror=alert(1)>", unsafeHtml);
    }

    private static async Task<string> RenderAsync<T>(string reply) where T
        : IComponent
    {
        await using var services =
            new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer =
            new HtmlRenderer(services,
            services.GetRequiredService<ILoggerFactory>());
        return await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var output = await renderer.RenderComponentAsync<T>(
                ParameterView.FromDictionary(new Dictionary<string,
                    object?> { ["Reply"] = reply }));
            return output.ToHtmlString();
        });
    }
    // [end:ch08-page-test]

    // [start:ch08-headers-test]
    [Fact]
    public async Task
        Responses_carry_a_strict_content_security_policy_and_friends()
    {
        using var host = new WebHost();

        var response =
            await host.As(WebHost.Priya)
            .GetAsync("/desk", TestContext.Current.CancellationToken);

        var csp =
            response.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("default-src 'self'", csp);
        // an injected remote image cannot load
        Assert.Contains("img-src 'self'", csp);
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Equal("nosniff",
            response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("no-referrer",
            response.Headers.GetValues("Referrer-Policy").Single());
    }
    // [end:ch08-headers-test]

    // [start:ch08-cors-test]
    [Fact]
    public async Task Cors_allows_only_the_desk_origin()
    {
        using var host = new WebHost();
        var ct = TestContext.Current.CancellationToken;
        using var client = host.As(WebHost.Priya);

        var good =
            new HttpRequestMessage(HttpMethod.Get, "/api/shipments/HF-2041");
        good.Headers.Add("Origin", "https://desk.halden.example");
        var evil =
            new HttpRequestMessage(HttpMethod.Get, "/api/shipments/HF-2041");
        evil.Headers.Add("Origin", "https://evil.attacker.example");

        var goodResponse = await client.SendAsync(good, ct);
        var evilResponse = await client.SendAsync(evil, ct);

        Assert.Equal("https://desk.halden.example",
            goodResponse.Headers.GetValues("Access-Control-Allow-Origin")
            .Single());
        Assert.False(
            evilResponse.Headers.Contains("Access-Control-Allow-Origin"));
    }
    // [end:ch08-cors-test]

    // [start:ch08-antiforgery-test]
    [Fact]
    public async Task A_form_post_without_an_antiforgery_token_is_refused()
    {
        using var host = new WebHost();
        var ct = TestContext.Current.CancellationToken;
        using var client = host.As(WebHost.Priya);

        var bare =
            await client.PostAsync("/desk/note",
            new FormUrlEncodedContent([new("note", "hi")]), ct);

        var form = await client.GetStringAsync("/desk/form", ct);
        var token = TokenField().Match(form).Groups["v"].Value;
        var withToken = await client.PostAsync("/desk/note",
            new FormUrlEncodedContent(
                [new("note", "hi"), new("__RequestVerificationToken", token)]),
                ct);

        Assert.Equal(HttpStatusCode.BadRequest, bare.StatusCode);
        Assert.Equal(HttpStatusCode.OK, withToken.StatusCode);
    }

    [GeneratedRegex(
        "name=\"__RequestVerificationToken\" value=\"(?<v>[^\"]+)\"")]
    private static partial Regex TokenField();
    // [end:ch08-antiforgery-test]

    [Fact]
    public async Task Security_txt_is_published_without_signing_in_and_is_not_stale()
    {
        using var host = new WebHost();

        var text = await host.As(null).GetStringAsync("/.well-known/security.txt", TestContext.Current.CancellationToken);

        Assert.Contains("Contact: mailto:", text);
        var expires = DateTimeOffset.Parse(Regex.Match(text, @"Expires: (\S+)").Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        // RFC 9116: at most a year ahead. Fails 30 days before expiry, as a reminder to renew it.
        Assert.InRange(expires, DateTimeOffset.UtcNow.AddDays(30), DateTimeOffset.UtcNow.AddYears(1));
    }

    // [start:ch08-usertoken-test]
    [Fact]
    public async Task The_agent_calls_apis_as_the_user_and_never_as_a_service()
    {
        var inner = new CapturingHandler();
        var exchanger = new FakeExchanger();
        using var withUser = new HttpMessageInvoker(
            new UserTokenHandler(new FixedToken("user-token-123"), exchanger,
                "api://halden-desk") { InnerHandler = inner });
        using var noUser = new HttpMessageInvoker(
            new UserTokenHandler(new FixedToken(null), exchanger,
                "api://halden-desk") { InnerHandler = inner });
        var ct = TestContext.Current.CancellationToken;

        await withUser.SendAsync(
            new HttpRequestMessage(HttpMethod.Get,
            "https://api.halden.example/x"), ct);

        // The user's own token is exchanged for one meant only for this
        // API; it is never forwarded.
        Assert.Equal("Bearer exchanged(user-token-123 for api://halden-desk)",
            inner.Seen!.Headers.Authorization!.ToString());
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            noUser.SendAsync(
                new HttpRequestMessage(HttpMethod.Get,
                "https://api.halden.example/x"), ct));
    }

    private sealed class FixedToken(string? token) : ICurrentUserToken
    {
        public string? Token { get; } = token;
    }

    private sealed class FakeExchanger : ITokenExchanger
    {
        public Task<string>
            ExchangeAsync(string subjectToken, string audience,
            CancellationToken ct) =>
            Task.FromResult($"exchanged({subjectToken} for {audience})");
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public HttpRequestMessage? Seen { get; private set; }

        protected override Task<HttpResponseMessage>
            SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Seen = request;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
    // [end:ch08-usertoken-test]
}
