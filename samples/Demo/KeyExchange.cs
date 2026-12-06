using System.Security.Cryptography;

namespace Demo;

public class KeyExchange
{
    public byte[] DeriveSecret(ECDiffieHellmanPublicKey peer)
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return ecdh.DeriveKeyMaterial(peer);
    }

    public byte[] WrapKey(RSA recipient, byte[] key) =>
        recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA256);

    public byte[] SignWithEcdsa(byte[] data)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        return ecdsa.SignData(data, HashAlgorithmName.SHA384);
    }

    public DSA LegacyDsa() => new DSACryptoServiceProvider(1024);
}
