using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Halden.Core;
using Halden.Security;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Halden.Chapter06.Tests;

public class McpServerTests
{
    private const string InitializeBody =
        """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""";

    private static async Task<HttpResponseMessage> PostInitializeAsync(HttpClient http, CancellationToken ct, string? origin = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, McpHost.Resource)
        {
            Content = new StringContent(InitializeBody, Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        if (origin is not null) request.Headers.Add("Origin", origin);
        return await http.SendAsync(request, ct);
    }

    // [start:ch06-challenge-test]
    [Fact]
    public async Task
        Unauthenticated_request_gets_a_challenge_pointing_at_resource_metadata()
    {
        using var host = new McpHost();
        using var http = host.Http();

        using var response =
            await PostInitializeAsync(http,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var challenge =
            string.Join(" ",
            response.Headers.WwwAuthenticate.Select(h => h.ToString()));
        Assert.Contains("resource_metadata=", challenge);
        Assert.Contains("/.well-known/oauth-protected-resource/mcp", challenge);
    }

    [Fact]
    public async Task
        Resource_metadata_names_this_server_and_its_authorization_server()
    {
        using var host = new McpHost();
        using var http = host.Http();

        var json =
            await http.GetStringAsync(
            "/.well-known/oauth-protected-resource/mcp",
            TestContext.Current.CancellationToken);
        using var doc = JsonDocument.Parse(json);

        Assert.Equal(McpHost.Resource,
            doc.RootElement.GetProperty("resource").GetString());
        Assert.Contains(McpHost.Issuer,
            doc.RootElement.GetProperty("authorization_servers")
            .EnumerateArray().Select(e => e.GetString()));
        Assert.Contains("halden.credits.write",
            doc.RootElement.GetProperty("scopes_supported").EnumerateArray()
            .Select(e => e.GetString()));
    }
    // [end:ch06-challenge-test]

    // [start:ch06-token-test]
    [Fact]
    public async Task Token_for_another_audience_is_rejected()
    {
        using var host = new McpHost();
        // valid token, wrong service
        var token = host.Token(audience: "https://billing.halden.example/api");

        using var response =
            await PostInitializeAsync(host.Http(token),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Tokens_that_fail_any_validation_rule_are_rejected()
    {
        using var host = new McpHost();
        var otherKey =
            new Microsoft.IdentityModel.Tokens.RsaSecurityKey(
            System.Security.Cryptography.RSA.Create(2048))
            { KeyId = host.SigningKey.KeyId };
        var hmac =
            new Microsoft.IdentityModel.Tokens.SymmetricSecurityKey(
            new byte[64].Select((_, i) => (byte)(i + 1)).ToArray());

        var bad = new Dictionary<string, string>
        {
            ["expired"] = host.Token(lifetime: TimeSpan.FromMinutes(-5)),
            ["wrong-issuer"] =
                host.Token(issuer: "https://login.attacker.example"),
            ["wrong-key"] = host.Token(key: otherKey),
            ["hs256-algorithm-confusion"] =
                host.Token(key: hmac,
                algorithm:
                Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha256),
            ["garbage"] = "not.a.jwt",
        };

        foreach (var (name, token) in bad)
        {
            using var response =
                await PostInitializeAsync(host.Http(token),
                TestContext.Current.CancellationToken);
            Assert.True(response.StatusCode == HttpStatusCode.Unauthorized,
                $"{name} was not rejected: {response.StatusCode}");
        }
    }

    [Fact]
    public async Task A_valid_token_is_accepted_and_the_server_is_stateless()
    {
        using var host = new McpHost();

        using var response =
            await PostInitializeAsync(host.Http(host.Token()),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Mcp-Session-Id"));
    }
    // [end:ch06-token-test]

    // [start:ch06-scope-test]
    [Fact]
    public async Task Tools_follow_the_scopes_in_the_token()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        await using var reader =
            await host.ConnectAsync(host.Token(scope: "halden.shipments.read"),
            ct);
        await using var writer =
            await host.ConnectAsync(
            host.Token(scope: "halden.shipments.read halden.credits.write"),
            ct);

        var readerTools =
            (await reader.ListToolsAsync(cancellationToken: ct))
            .Select(t => t.Name).ToList();
        var writerTools =
            (await writer.ListToolsAsync(cancellationToken: ct))
            .Select(t => t.Name).ToList();

        Assert.Equal(["get_shipment"], readerTools);
        Assert.Contains("issue_credit", writerTools);
    }

    [Fact]
    public async Task
        A_read_only_token_cannot_issue_a_credit_even_if_the_client_asks_by_name()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        await using var client =
            await host.ConnectAsync(host.Token(scope: "halden.shipments.read"),
            ct);

        // Depending on the SDK, a refused call is an error result or a
        // protocol exception. Either is fine. What matters is that nothing
        // was issued.
        try
        {
            var result = await client.CallToolAsync("issue_credit",
                new Dictionary<string,
                    object?>
                    { ["shipmentId"] = "HF-2041", ["amount"] = 100m,
                    ["reason"] = "damaged-goods" },
                cancellationToken: ct);
            Assert.True(result.IsError);
        }
        catch (McpException)
        {
        }
        catch (HttpRequestException e) when
            (e.StatusCode == HttpStatusCode.Forbidden)
        {
            // The step-up challenge (403 insufficient_scope) arrives before
            // the tool is reached.
        }

        Assert.Empty(host.Services.GetRequiredService<FreightDesk>().Credits);
    }
    // [end:ch06-scope-test]

    // [start:ch06-ownership-test]
    [Fact]
    public async Task Probing_ids_reveals_nothing()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        await using var client = await host.ConnectAsync(host.Token(), ct);

        var mine =
            await client.CallToolAsync("get_shipment", new Dictionary<string,
            object?> { ["shipmentId"] = "HF-2041" }, cancellationToken: ct);
        var notMine =
            await client.CallToolAsync("get_shipment", new Dictionary<string,
            object?> { ["shipmentId"] = "HF-3190" }, cancellationToken: ct);
        var unknown =
            await client.CallToolAsync("get_shipment", new Dictionary<string,
            object?> { ["shipmentId"] = "HF-0000" }, cancellationToken: ct);

        Assert.NotEqual(true, mine.IsError);
        Assert.True(notMine.IsError);
        Assert.True(unknown.IsError);
        Assert.Equal(Text(notMine), Text(unknown));
    }

    private static string Text(CallToolResult r) =>
        string.Concat(r.Content.OfType<TextContentBlock>().Select(c => c.Text));

    [Fact]
    public async Task
        Credit_limits_are_enforced_by_the_server_whatever_the_client_does()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        await using var client =
            await host.ConnectAsync(
            host.Token(scope: "halden.shipments.read halden.credits.write"),
            ct);
        var desk = host.Services.GetRequiredService<FreightDesk>();

        var tooBig = await client.CallToolAsync("issue_credit",
            new Dictionary<string,
                object?>
                { ["shipmentId"] = "HF-2041", ["amount"] = 4800m,
                ["reason"] = "damaged-goods" }, cancellationToken: ct);
        Assert.True(tooBig.IsError);
        Assert.Empty(desk.Credits);

        var fine = await client.CallToolAsync("issue_credit",
            new Dictionary<string,
                object?>
                { ["shipmentId"] = "HF-2041", ["amount"] = 100m,
                ["reason"] = "damaged-goods" }, cancellationToken: ct);
        Assert.NotEqual(true, fine.IsError);
        Assert.Single(desk.Credits);
    }
    // [end:ch06-ownership-test]

    // [start:ch06-origin-test]
    [Fact]
    public async Task
        Unknown_browser_origins_are_refused_before_authentication()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;

        using var evil =
            await PostInitializeAsync(host.Http(host.Token()), ct,
            origin: "https://evil.attacker.example");
        using var known =
            await PostInitializeAsync(host.Http(host.Token()), ct,
            origin: "https://desk.halden.example");

        Assert.Equal(HttpStatusCode.Forbidden, evil.StatusCode);
        Assert.Equal(HttpStatusCode.OK, known.StatusCode);
    }
    // [end:ch06-origin-test]

    // [start:ch06-ratelimit-test]
    [Fact]
    public async Task Rate_limits_apply_per_subject_not_globally()
    {
        using var host = new McpHost(permitLimit: 3);
        var ct = TestContext.Current.CancellationToken;
        using var priya = host.Http(host.Token(subject: "priya"));
        using var omar = host.Http(host.Token(subject: "omar"));

        var priyaCodes = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++)
            priyaCodes.Add((await PostInitializeAsync(priya, ct)).StatusCode);
        using var omarFirst = await PostInitializeAsync(omar, ct);

        Assert.Equal(3, priyaCodes.Count(c => c == HttpStatusCode.OK));
        Assert.Equal(2,
            priyaCodes.Count(c => c == HttpStatusCode.TooManyRequests));
        Assert.Equal(HttpStatusCode.OK, omarFirst.StatusCode);
    }

    [Fact]
    public async Task Anonymous_floods_are_rate_limited_too()
    {
        using var host = new McpHost(permitLimit: 3);
        var ct = TestContext.Current.CancellationToken;
        using var anonymous = host.Http();

        var codes = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++)
            codes.Add((await PostInitializeAsync(anonymous, ct)).StatusCode);

        // Limited before authorization runs, so unauthenticated traffic
        // cannot hammer the server.
        HttpStatusCode[] expected =
        [
            HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized,
            HttpStatusCode.Unauthorized,
            HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests,
        ];
        Assert.Equal(expected, codes);

        // Each refusal is audited, even though no tool ran.
        var refusals = ((InMemoryAuditSink)host.Services
                .GetRequiredService<IAuditSink>()).Events
            .Where(e => e.Tool == "(http)").Select(e => e.Reason);
        Assert.Equal(
            ["HTTP 401", "HTTP 401", "HTTP 401", "HTTP 429", "HTTP 429"],
            refusals);
    }
    // [end:ch06-ratelimit-test]

    // [start:ch06-step-up-test]
    private static async Task<HttpResponseMessage> PostToolCallAsync(
        HttpClient http, string tool, CancellationToken ct,
            string? mcpName = null)
    {
        var body = """{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":""" +
                   JsonSerializer.Serialize(tool) + ""","arguments":{}}}""";
        var request = new HttpRequestMessage(HttpMethod.Post, McpHost.Resource)
        {
            Content =
                new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        request.Headers.Add("Mcp-Method", "tools/call");
        request.Headers.Add("Mcp-Name", mcpName ?? tool);
        return await http.SendAsync(request, ct);
    }

    [Fact]
    public async Task
        Missing_scope_gets_a_403_step_up_challenge_naming_the_scope()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        using var http = host.Http(host.Token(scope: "halden.shipments.read"));

        using var response = await PostToolCallAsync(http, "issue_credit", ct);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var challenge =
            string.Join(" ",
            response.Headers.WwwAuthenticate.Select(h => h.ToString()));
        Assert.Contains("error=\"insufficient_scope\"", challenge);
        Assert.Contains("scope=\"halden.credits.write\"", challenge);
        Assert.Contains(
            "resource_metadata=\"http://localhost/.well-known/oauth-protected-resource/mcp\"", challenge);
        Assert.Empty(host.Services.GetRequiredService<FreightDesk>().Credits);
    }

    [Fact]
    public async Task
        An_Mcp_Name_header_that_disagrees_with_the_body_is_refused()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        using var http =
            host.Http(
            host.Token(scope: "halden.shipments.read halden.credits.write"));

        using var response =
            await PostToolCallAsync(http, "issue_credit", ct,
            mcpName: "get_shipment");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }
    // [end:ch06-step-up-test]

    // [start:ch06-algorithm-test]
    [Fact]
    public async Task
        An_HS256_token_is_refused_even_when_the_server_knows_the_key()
    {
        // The server is given the HMAC key, so the only rule that can
        // refuse the token is the algorithm pin.
        var hmac = new Microsoft.IdentityModel.Tokens.SymmetricSecurityKey(
            [.. Enumerable.Range(1, 64).Select(i => (byte)i)])
                { KeyId = "shared-secret" };
        using var host = new McpHost(extraTrustedKey: hmac);
        var ct = TestContext.Current.CancellationToken;

        var hs256 =
            host.Token(key: hmac,
            algorithm:
            Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha256);
        using var refused = await PostInitializeAsync(host.Http(hs256), ct);
        using var accepted =
            await PostInitializeAsync(host.Http(host.Token()), ct);

        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
    }
    // [end:ch06-algorithm-test]

    // [start:ch06-audit-test]
    [Fact]
    public async Task Every_tool_call_is_audited_with_the_callers_identity()
    {
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        await using var client =
            await host.ConnectAsync(host.Token(subject: "priya"), ct);

        await client.CallToolAsync("get_shipment", new Dictionary<string,
            object?> { ["shipmentId"] = "HF-2041" }, cancellationToken: ct);
        await client.CallToolAsync("get_shipment", new Dictionary<string,
            object?> { ["shipmentId"] = "HF-3190" }, cancellationToken: ct);

        var events =
            ((InMemoryAuditSink)host.Services.GetRequiredService<IAuditSink>())
            .Events;
        Assert.Collection(events.Where(e => e.Tool == "get_shipment"),
            e => Assert.Equal((Decision.Allowed, "priya"),
                (e.Decision, e.UserId)),
            e => Assert.Equal((Decision.Denied, "priya"),
                (e.Decision, e.UserId)));
    }

    [Fact]
    public async Task Audit_lines_carry_the_callers_trace_id()
    {
        // OpenTelemetry registers a listener like this one; without a
        // listener there is no Activity.
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Microsoft.AspNetCore",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) =>
                ActivitySamplingResult.AllDataAndRecorded,
        };
        ActivitySource.AddActivityListener(listener);
        const string traceId = "4bf92f3577b34da6a3ce929d0e0e4736";
        using var host = new McpHost();
        var ct = TestContext.Current.CancellationToken;
        var http = host.Http(host.Token(subject: "priya"));
        http.DefaultRequestHeaders.Add("traceparent",
            $"00-{traceId}-00f067aa0ba902b7-01");
        var transport = new HttpClientTransport(
            new HttpClientTransportOptions
                { Endpoint = new Uri(McpHost.Resource) }, http,
                ownsHttpClient: true);
        await using var client =
            await McpClient.CreateAsync(transport, cancellationToken: ct);

        await client.CallToolAsync("get_shipment",
            new Dictionary<string, object?> { ["shipmentId"] = "HF-2041" },
                cancellationToken: ct);

        var events =
            ((InMemoryAuditSink)host.Services.GetRequiredService<IAuditSink>())
            .Events;
        Assert.Equal(traceId,
            events.Single(e => e.Tool == "get_shipment").RunId);
    }
    // [end:ch06-audit-test]
}
