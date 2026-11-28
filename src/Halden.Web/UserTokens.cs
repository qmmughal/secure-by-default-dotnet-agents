namespace Halden.Web;

/// <summary>The signed-in user's own token for this request. There is deliberately no fallback identity.</summary>
public interface ICurrentUserToken
{
    string? Token { get; }
}

/// <summary>
/// Swaps the user's token for one minted for a single downstream audience
/// (for example OAuth 2.0 Token Exchange, RFC 8693, or Microsoft Entra
/// on-behalf-of). The token the user sent to us is never forwarded, so a
/// downstream service cannot replay it against us or anyone else.
/// </summary>
public interface ITokenExchanger
{
    Task<string> ExchangeAsync(string subjectToken, string audience, CancellationToken ct);
}

public sealed class UserTokenHandler(ICurrentUserToken current, ITokenExchanger exchanger, string audience)
    : DelegatingHandler
{
    // [start:user-token-handler]
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var token = current.Token ?? throw new InvalidOperationException(
            "No user token. Refusing to call the API with a service identity.");
        var exchanged =
            await exchanger.ExchangeAsync(token, audience, cancellationToken);
        request.Headers.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer",
                exchanged);
        return await base.SendAsync(request, cancellationToken);
    }
    // [end:user-token-handler]
}

/// <summary>The agent's typed client for the shipment API. It can only ever act as the user.</summary>
public sealed class DeskApiClient(HttpClient http)
{
    /// <summary>The shipment as JSON, or null when it is unknown or not the user's (the API does not say which).</summary>
    public async Task<string?> GetShipmentAsync(string id, CancellationToken ct)
    {
        using var response = await http.GetAsync($"/api/shipments/{Uri.EscapeDataString(id)}", ct);
        return response.IsSuccessStatusCode ? await response.Content.ReadAsStringAsync(ct) : null;
    }
}

public static class DeskApiRegistration
{
    // [start:desk-api-client]
    public static IHttpClientBuilder AddDeskApiClient(
        this IServiceCollection services, Uri baseAddress, string audience) =>
        services
            .AddHttpClient<DeskApiClient>(c => c.BaseAddress = baseAddress)
            .AddHttpMessageHandler(sp => new UserTokenHandler(
                sp.GetRequiredService<ICurrentUserToken>(),
                sp.GetRequiredService<ITokenExchanger>(),
                audience));
    // [end:desk-api-client]
}
