using System.Net;
using Halden.Web;

namespace Halden.Chapter08.Tests;

public class SsrfTests
{
    // [start:ch08-ssrf-ranges-test]
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.1.2.3", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.255", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.168.1.1", true)]
    [InlineData("169.254.169.254", true)]        // cloud metadata
    [InlineData("100.64.0.1", true)]             // carrier-grade NAT
    [InlineData("0.0.0.0", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456::1", true)]
    [InlineData("::ffff:127.0.0.1", true)]       // IPv4-mapped loopback
    [InlineData("::ffff:169.254.169.254", true)] // IPv4-mapped metadata
    // NAT64 wrapping 169.254.169.254
    [InlineData("64:ff9b::a9fe:a9fe", true)]
    [InlineData("2002:7f00:0001::", true)]       // 6to4 wrapping 127.0.0.1
    [InlineData("8.8.8.8", false)]
    [InlineData("93.184.216.34", false)]
    [InlineData("2606:4700:4700::1111", false)]
    public void
        Internal_and_special_addresses_are_blocked(string address, bool blocked)
    {
        Assert.Equal(blocked, SsrfGuard.IsBlocked(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("http://2130706433/")]      // decimal for 127.0.0.1
    [InlineData("http://0x7f000001/")]      // hex
    [InlineData("http://0177.0.0.1/")]      // octal
    [InlineData("http://127.1/")]           // short form
    [InlineData("http://[::ffff:7f00:1]/")] // mapped, bracketed
    public async Task
        Obfuscated_loopback_forms_are_normalised_then_blocked(string url)
    {
        var host = new Uri(url).Host.Trim('[', ']');
        var addresses =
            await SafeHttp.SystemDns(host,
            TestContext.Current.CancellationToken);

        Assert.All(addresses,
            a => Assert.True(SsrfGuard.IsBlocked(a), $"{url} -> {a}"));
    }
    // [end:ch08-ssrf-ranges-test]

    // [start:ch08-ssrf-client-test]
    [Fact]
    public async Task
        The_safe_client_refuses_a_name_that_resolves_to_the_metadata_address()
    {
        using var client =
            SafeHttp.Create((_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("169.254.169.254") }));

        var ex = await Assert.ThrowsAsync<HttpRequestException>(
            () => client.GetAsync(
                "http://metadata.attacker.example/latest/meta-data/",
                TestContext.Current.CancellationToken));

        Assert.Contains("not allowed", ex.Message + ex.InnerException?.Message);
    }

    [Fact]
    public async Task One_bad_answer_among_good_ones_is_enough_to_refuse()
    {
        using var client =
            SafeHttp.Create((_, _) =>
            Task.FromResult(
            new[] { IPAddress.Parse("93.184.216.34"),
            IPAddress.Parse("10.0.0.7") }));

        await Assert.ThrowsAsync<HttpRequestException>(
            () => client.GetAsync("http://rebind.attacker.example/",
                TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task
        A_plain_client_reaches_a_loopback_service_and_the_safe_client_does_not()
    {
        var ct = TestContext.Current.CancellationToken;
        var port = FreePort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var serving = Task.Run(async () =>
        {
            var context = await listener.GetContextAsync();
            await context.Response.OutputStream.WriteAsync(
                "internal-admin-panel"u8.ToArray(), ct);
            context.Response.Close();
        }, ct);

        using var plain = new HttpClient();
        var body = await plain.GetStringAsync($"http://127.0.0.1:{port}/", ct);
        await serving;
        Assert.Equal("internal-admin-panel", body);   // the bug, demonstrated

        using var safe = SafeHttp.Create();
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            safe.GetAsync($"http://127.0.0.1:{port}/", ct));
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            safe.GetAsync($"http://localhost:{port}/", ct));
    }

    private static int FreePort()
    {
        var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }
    // [end:ch08-ssrf-client-test]
}
