using System.Security.Cryptography;

namespace Demo;

// Curves chosen by name or OID: PqcScan maps the CNG, SEC 2 and OID names to P-256, P-384 and P-521.
public class Curves
{
    public ECDsa DeviceKey() => ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256r1"));

    public byte[] Agree(ECDiffieHellmanPublicKey peer)
    {
        var curve = ECCurve.CreateFromOid(new Oid("1.3.132.0.34"));
        using var ecdh = ECDiffieHellman.Create(curve);
        return ecdh.DeriveKeyMaterial(peer);
    }
}
