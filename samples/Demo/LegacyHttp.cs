using System.Net;

namespace Demo;

// Legacy HttpWebRequest client: the TLS versions come from ServicePointManager.
public static class LegacyHttp
{
#pragma warning disable SYSLIB0014 // ServicePointManager and WebRequest are obsolete
    public static void Configure() =>
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11 | SecurityProtocolType.Tls12;

    public static WebResponse Get(string url) => WebRequest.Create(url).GetResponse();
#pragma warning restore SYSLIB0014
}
