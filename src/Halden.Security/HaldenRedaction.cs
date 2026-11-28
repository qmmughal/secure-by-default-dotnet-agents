using Microsoft.Extensions.Compliance.Classification;
using Microsoft.Extensions.Compliance.Redaction;
using Microsoft.Extensions.DependencyInjection;

namespace Halden.Security;

public static class HaldenData
{
    /// <summary>Personal data, such as names and email addresses: erased.</summary>
    public static DataClassification Pii { get; } = new("Halden", "Pii");

    /// <summary>Identifiers that logs must still correlate on, such as shipment ids: keyed hash.</summary>
    public static DataClassification Pseudonymised { get; } = new("Halden", "Pseudonymised");

    /// <summary>Data that is safe to log as it is.</summary>
    public static DataClassification Public { get; } = new("Halden", "Public");
}

/// <summary>
/// Wires Microsoft.Extensions.Compliance.Redaction: PII is erased,
/// pseudonymised identifiers are replaced by a keyed HMAC (stable, so logs
/// still join), public data passes through.
/// </summary>
public static class HaldenRedaction
{
    // [start:redaction-setup]
    public static ServiceProvider Build(string base64Key)
    {
        var services = new ServiceCollection();
        services.AddRedaction(builder =>
        {
            builder.SetRedactor<ErasingRedactor>(
                new DataClassificationSet(HaldenData.Pii));
            builder.SetHmacRedactor(o => { o.Key = base64Key; o.KeyId = 1; },
                new DataClassificationSet(HaldenData.Pseudonymised));
            builder.SetRedactor<NullRedactor>(
                new DataClassificationSet(HaldenData.Public));
        });
        return services.BuildServiceProvider();
    }

    public static string
        Redact(IServiceProvider sp, DataClassification classification,
        string value) =>
        sp.GetRequiredService<IRedactorProvider>().GetRedactor(classification)
            .Redact(value);
    // [end:redaction-setup]
}
