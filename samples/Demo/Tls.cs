using System.Net.Security;
using System.Security.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

namespace Demo;

// TLS versions pinned in code (PQC030).
public static class TlsSetup
{
    // TLS 1.2 only: no hybrid ML-KEM key exchange.
    public static HttpClient Client() =>
        new(new HttpClientHandler { SslProtocols = SslProtocols.Tls12 });

    // TLS 1.1 is deprecated; with TLS 1.3 also enabled, TLS 1.2 is not reported.
    public static SslClientAuthenticationOptions LegacyPartner(string host) => new()
    {
        TargetHost = host,
        EnabledSslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12 | SslProtocols.Tls13,
    };

    // Kestrel HTTPS endpoints: TLS 1.2 only.
    public static void Kestrel(WebApplicationBuilder builder) =>
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.ConfigureHttpsDefaults(https =>
            https.SslProtocols = SslProtocols.Tls12));
}
