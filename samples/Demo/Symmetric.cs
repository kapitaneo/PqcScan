using System.Security.Cryptography;

namespace Demo;

// Not quantum-vulnerable, but below CNSA 2.0: reported only with --profile cnsa2 (PQC050, PQC051).
public class Symmetric
{
    public byte[] Encrypt(byte[] data)
    {
        using var aes = Aes.Create();
        aes.KeySize = 128;
        return aes.EncryptCbc(data, aes.IV);
    }

    public byte[] Fingerprint(byte[] data) => SHA256.HashData(data);
}
