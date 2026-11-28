using System.Net;
using System.Net.Sockets;

namespace Halden.Web;

/// <summary>Decides whether an address is somewhere an agent's fetch tool must never connect to.</summary>
public static class SsrfGuard
{
    // [start:ssrf-ranges]
    public static bool IsBlocked(IPAddress address)
    {
        // IPv4-mapped (::ffff:a.b.c.d) and other embedded IPv4 forms are judged as the IPv4 they carry.
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && TryEmbeddedV4(address, out var embedded))
            return IsBlocked(embedded);

        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return true;

        var b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] == 0                                      // 0.0.0.0/8
                || b[0] == 10                                     // 10.0.0.0/8
                || (b[0] == 100 && b[1] is >= 64 and <= 127)      // 100.64.0.0/10 carrier-grade NAT
                || (b[0] == 169 && b[1] == 254)                   // 169.254.0.0/16 link-local, cloud metadata
                || (b[0] == 172 && b[1] is >= 16 and <= 31)       // 172.16.0.0/12
                || (b[0] == 192 && b[1] == 168)                   // 192.168.0.0/16
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)        // 192.0.0.0/24
                || b[0] >= 224;                                   // multicast, reserved, broadcast
        }

        return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast
            || (b[0] & 0xFE) == 0xFC;                             // fc00::/7 unique local
    }

    private static ReadOnlySpan<byte> Nat64Prefix => [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

    private static bool TryEmbeddedV4(IPAddress v6, out IPAddress v4)
    {
        var b = v6.GetAddressBytes();
        // 64:ff9b::/96 (NAT64) carries IPv4 in the last four bytes; 2002::/16 (6to4) in bytes 2..5.
        if (b.AsSpan(0, 12).SequenceEqual(Nat64Prefix))
        { v4 = new IPAddress(b.AsSpan(12, 4)); return true; }
        if (b[0] == 0x20 && b[1] == 0x02)
        { v4 = new IPAddress(b.AsSpan(2, 4)); return true; }
        v4 = IPAddress.None;
        return false;
    }
    // [end:ssrf-ranges]
}

public static class SafeHttp
{
    public delegate Task<IPAddress[]> Resolver(string host, CancellationToken ct);

    public static Resolver SystemDns { get; } = (host, ct) => Dns.GetHostAddressesAsync(host, ct);

    // [start:safe-http]
    /// <summary>
    /// An HttpClient for tools that fetch URLs a model chose. The address is checked AFTER DNS resolution,
    /// on the very address the socket then connects to, so DNS rebinding cannot swap it afterwards.
    /// Redirects are not followed: each hop would need the same check.
    /// </summary>
    public static HttpClient Create(Resolver? resolver = null)
    {
        resolver ??= SystemDns;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,   // with a proxy, the callback would see the proxy's address, not the destination's
            ConnectTimeout = TimeSpan.FromSeconds(5),
            ConnectCallback = async (context, ct) =>
            {
                var addresses = await resolver(context.DnsEndPoint.Host, ct);
                var allowed = addresses.FirstOrDefault(a => !SsrfGuard.IsBlocked(a))
                    ?? throw new HttpRequestException($"Connection to {context.DnsEndPoint.Host} is not allowed.");
                if (addresses.Any(SsrfGuard.IsBlocked))
                    throw new HttpRequestException($"Connection to {context.DnsEndPoint.Host} is not allowed.");

                var socket = new Socket(allowed.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(allowed, context.DnsEndPoint.Port), ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };
        return new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1_000_000 };
    }
    // [end:safe-http]
}

/// <summary>Sends the signed-in user's own token to downstream APIs. There is deliberately no fallback identity.</summary>
public interface ICurrentUserToken
{
    string? Token { get; }
}

public sealed class UserTokenHandler(ICurrentUserToken current) : DelegatingHandler
{
    // [start:user-token-handler]
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = current.Token
            ?? throw new InvalidOperationException("No user token. Refusing to call the API with a service identity.");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return base.SendAsync(request, cancellationToken);
    }
    // [end:user-token-handler]
}
