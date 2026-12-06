using System.Security.Cryptography.X509Certificates;
using Azure.Core;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

namespace Demo;

// ASP.NET Core Data Protection keys at rest: both options wrap the key ring with RSA (PQC020).
public static class DataProtectionSetup
{
    public static void WithCertificate(IServiceCollection services, X509Certificate2 certificate) =>
        services.AddDataProtection()
            .PersistKeysToFileSystem(new DirectoryInfo("/var/keys"))
            .ProtectKeysWithCertificate(certificate);

    public static void WithKeyVault(IServiceCollection services, Uri keyId, TokenCredential credential) =>
        services.AddDataProtection().ProtectKeysWithAzureKeyVault(keyId, credential);
}
