package lab;

import java.security.SecureRandom;
import java.util.Base64;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyGenerationParameters;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusKeyPairGenerator;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters;
import org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusSigner;

public final class LegacySphincs_SHAKE_128s {
    private static final byte[] DATA = "a release to sign".getBytes();

    public static void main(String[] args) throws Exception {
        SPHINCSPlusKeyPairGenerator generator = new SPHINCSPlusKeyPairGenerator();
        generator.init(new SPHINCSPlusKeyGenerationParameters(new SecureRandom(), SPHINCSPlusParameters.shake_128s));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        SPHINCSPlusSigner signer = new SPHINCSPlusSigner();
        signer.init(true, pair.getPrivate());
        byte[] signature = signer.generateSignature(DATA);
        SPHINCSPlusSigner verifier = new SPHINCSPlusSigner();
        verifier.init(false, pair.getPublic());
        boolean verified = verifier.verifySignature(DATA, signature);
        byte[] spki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(pair.getPublic()).getEncoded();
        System.out.println("{\"spki\":\"" + Base64.getEncoder().encodeToString(spki) + "\",\"signature\":" + signature.length + ",\"verified\":" + verified + "}");
    }
}
