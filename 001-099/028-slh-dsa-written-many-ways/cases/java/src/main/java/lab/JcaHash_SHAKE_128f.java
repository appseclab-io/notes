package lab;

import java.security.SecureRandom;
import java.util.Base64;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class JcaHash_SHAKE_128f {
    private static final byte[] DATA = "a release to sign".getBytes();

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator generator = KeyPairGenerator.getInstance("HASH-SLH-DSA", "BC");
        generator.initialize(SLHDSAParameterSpec.slh_dsa_shake_128f_with_shake128, new SecureRandom());
        KeyPair pair = generator.generateKeyPair();
        Signature signer = Signature.getInstance("HASH-SLH-DSA", "BC");
        signer.initSign(pair.getPrivate());
        signer.update(DATA);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("HASH-SLH-DSA", "BC");
        verifier.initVerify(pair.getPublic());
        verifier.update(DATA);
        boolean verified = verifier.verify(signature);
        byte[] spki = pair.getPublic().getEncoded();
        System.out.println("{\"spki\":\"" + Base64.getEncoder().encodeToString(spki) + "\",\"signature\":" + signature.length + ",\"verified\":" + verified + "}");
    }
}
