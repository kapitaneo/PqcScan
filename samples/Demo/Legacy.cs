using Org.BouncyCastle.Crypto.Signers;

namespace Demo;

public class Legacy
{
    public Ed25519Signer CreateSigner() => new Ed25519Signer();
}
