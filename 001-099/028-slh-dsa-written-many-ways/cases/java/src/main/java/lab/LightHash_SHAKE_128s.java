package lab;

import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.signers.HashSLHDSASigner;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;

public final class LightHash_SHAKE_128s {
    private static final byte[] DATA = "a release to sign".getBytes();

    public static void main(String[] args) throws Exception {
        SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
        generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.shake_128s_with_shake128));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        HashSLHDSASigner signer = new HashSLHDSASigner();
        signer.init(true, pair.getPrivate());
        signer.update(DATA, 0, DATA.length);
        byte[] signature = signer.generateSignature();
        HashSLHDSASigner verifier = new HashSLHDSASigner();
        verifier.init(false, pair.getPublic());
        verifier.update(DATA, 0, DATA.length);
        boolean verified = verifier.verifySignature(signature);
        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();
        System.out.println("{\"spki\":\"" + Base64.getEncoder().encodeToString(spki) + "\",\"signature\":" + signature.length + ",\"verified\":" + verified + "}");
    }
}
