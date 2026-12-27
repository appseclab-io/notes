package lab;

import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;

public final class Light_SHAKE_192f {
    private static final byte[] DATA = "a release to sign".getBytes();

    public static void main(String[] args) throws Exception {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.shake_192f));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        SLHDSASigner signer = new SLHDSASigner();
        signer.init(true, pair.getPrivate());
        byte[] signature = signer.generateSignature(DATA);
        SLHDSASigner verifier = new SLHDSASigner();
        verifier.init(false, pair.getPublic());
        boolean verified = verifier.verifySignature(DATA, signature);
        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();
        System.out.println("{\"spki\":\"" + Base64.getEncoder().encodeToString(spki) + "\",\"signature\":" + signature.length + ",\"verified\":" + verified + "}");
    }
}
