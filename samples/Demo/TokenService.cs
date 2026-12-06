// Demo code for PqcScan: typical places where quantum-vulnerable crypto hides in a .NET app.
// It is scanned, not built (it references IdentityModel and BouncyCastle types on purpose).
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.Tokens;

namespace Demo;

public class TokenService
{
    private readonly RSA _rsa = RSA.Create(2048);

    public SigningCredentials Credentials() =>
        new SigningCredentials(new RsaSecurityKey(_rsa), SecurityAlgorithms.RsaSha256);

    public byte[] Sign(byte[] data) =>
        _rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public RSA? FromCertificate(X509Certificate2 cert) => cert.GetRSAPrivateKey();

    public string Algorithm => "ES256";
}
