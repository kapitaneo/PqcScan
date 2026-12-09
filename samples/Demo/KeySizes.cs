using System.Security.Cryptography;

namespace Demo;

// Key sizes set after the key is created: PqcScan reads them from the KeySize assignment.
public class KeySizes
{
    private readonly RSA _signingKey = RSA.Create();

    public KeySizes() => _signingKey.KeySize = 3072;

    public byte[] Sign(byte[] data) =>
        _signingKey.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);

    public byte[] LegacyEncrypt(byte[] data)
    {
        using RSA rsa = RSA.Create();
        rsa.KeySize = 1024;
        return rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
    }

    public DSA LegacyDsa() => new DSACryptoServiceProvider { KeySize = 1024 };
}
