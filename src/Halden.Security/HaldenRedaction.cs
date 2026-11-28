using Microsoft.Extensions.Compliance.Classification;
using Microsoft.Extensions.Compliance.Redaction;
using Microsoft.Extensions.DependencyInjection;

namespace Halden.Security;

public static class HaldenData
{
    public static DataClassification Pii { get; } = new("Halden", "Pii");

    public static DataClassification Public { get; } = new("Halden", "Public");
}

/// <summary>Wires Microsoft.Extensions.Compliance.Redaction: PII is hashed with a keyed HMAC, public data passes through.</summary>
public static class HaldenRedaction
{
    // [start:redaction-setup]
    public static ServiceProvider Build(string base64Key)
    {
        var services = new ServiceCollection();
        services.AddRedaction(builder =>
        {
            builder.SetRedactor<ErasingRedactor>(new DataClassificationSet(HaldenData.Pii));
            builder.SetHmacRedactor(o => { o.Key = base64Key; o.KeyId = 1; }, new DataClassificationSet(HaldenData.Public));
        });
        return services.BuildServiceProvider();
    }

    public static string Redact(IServiceProvider sp, DataClassification classification, string value) =>
        sp.GetRequiredService<IRedactorProvider>().GetRedactor(classification).Redact(value);
    // [end:redaction-setup]
}
