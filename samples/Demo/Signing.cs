using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace Demo;

// Detached CMS (PKCS#7) signatures on release artifacts (PQC032).
public static class ReleaseSigning
{
    public static byte[] Sign(byte[] artifact, X509Certificate2 certificate)
    {
        var cms = new SignedCms(new ContentInfo(artifact), detached: true);
        cms.ComputeSignature(new CmsSigner(certificate));
        return cms.Encode();
    }

    public static void Verify(byte[] artifact, byte[] signature)
    {
        var cms = new SignedCms(new ContentInfo(artifact), detached: true);
        cms.Decode(signature);
        cms.CheckSignature(verifySignatureOnly: true);
    }

    // The same with an ML-DSA key (.NET 10): quantum-safe inventory.
    public static byte[] SignPostQuantum(byte[] artifact, X509Certificate2 certificate, MLDsa key)
    {
        var cms = new SignedCms(new ContentInfo(artifact), detached: true);
        cms.ComputeSignature(new CmsSigner(SubjectIdentifierType.SubjectKeyIdentifier, certificate, key));
        return cms.Encode();
    }
}
