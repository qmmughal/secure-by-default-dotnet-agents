using Azure.Core;
using Azure.Identity;

namespace Halden.Identity;

public static class HaldenCredentials
{
    // [start:credentials]
    /// <summary>
    /// Production: the platform-issued managed identity, so there is no
    /// secret to leak or rotate. Development: the developer's own signed-in
    /// Azure CLI identity, never a shared key in a file.
    /// </summary>
    public static TokenCredential ForEnvironment(bool isProduction) =>
        isProduction
            ? new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned)
            : new AzureCliCredential();
    // [end:credentials]
}
