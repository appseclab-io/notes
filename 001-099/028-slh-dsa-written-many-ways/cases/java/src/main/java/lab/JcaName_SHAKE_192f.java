package lab;

import java.security.SecureRandom;
import java.util.Base64;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public final class JcaName_SHAKE_192f {
    private static final byte[] DATA = "a release to sign".getBytes();
    private static final String ALGORITHM = "SLH-DSA-SHAKE-192F";

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM, "BC");
        KeyPair pair = generator.generateKeyPair();
        Signature signer = Signature.getInstance(ALGORITHM, "BC");
        signer.initSign(pair.getPrivate());
        signer.update(DATA);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance(ALGORITHM, "BC");
        verifier.initVerify(pair.getPublic());
        verifier.update(DATA);
        boolean verified = verifier.verify(signature);
        byte[] spki = pair.getPublic().getEncoded();
        System.out.println("{\"spki\":\"" + Base64.getEncoder().encodeToString(spki) + "\",\"signature\":" + signature.length + ",\"verified\":" + verified + "}");
    }
}
