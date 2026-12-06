using System.Security.Cryptography;

namespace Demo;

public class PostQuantum
{
    public void Example(byte[] data)
    {
        using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        kem.Encapsulate(out byte[] ciphertext, out byte[] secret);

        using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        byte[] signature = signer.SignData(data);
    }
}
