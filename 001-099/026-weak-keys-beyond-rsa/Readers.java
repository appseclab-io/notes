// What the JDK (SunEC and its ML-KEM/ML-DSA) and BouncyCastle do with each case.
// java -cp bcprov.jar Readers.java <cases folder> < run-keys JSON
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.regex.*;
import javax.crypto.*;

public class Readers {
  static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x)); return s.toString(); }
  static byte[] unhex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16); return b; }
  static String field(String json, String k) { Matcher m = Pattern.compile("\"" + Pattern.quote(k) + "\": \"([^\"]*)\"").matcher(json); return m.find() ? m.group(1) : null; }
  static String esc(Throwable e) { String s = e.getClass().getSimpleName() + ": " + e.getMessage(); s = s.split("\n")[0]; if (s.length() > 160) s = s.substring(0, 160); return s.replace("\\", "\\\\").replace("\"", "'"); }
  static void emit(String reader, String id, String rest) { System.out.println("{\"reader\": \"" + reader + "\", \"case\": \"" + id + "\", " + rest + "}"); }

  public static void main(String[] a) throws Exception {
    String priv = new String(System.in.readAllBytes());
    Provider bc = (Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider").getDeclaredConstructor().newInstance();
    String bcName = "bouncycastle-" + bc.getVersionStr();
    String jdkName = "jdk-" + Runtime.version().feature();
    List<Path> files = new ArrayList<>();
    try (var s = Files.list(Path.of(a[0]))) { s.filter(p -> p.toString().endsWith(".json")).sorted().forEach(files::add); }
    for (Path f : files) {
      String c = Files.readString(f);
      String id = field(c, "id"), fam = field(c, "family");
      for (Provider p : new Provider[] { null, bc }) {
        String reader = p == null ? jdkName : bcName;
        String kfAlg = switch (fam) { case "X25519" -> "XDH"; case "Ed25519" -> "Ed25519"; case "P-256", "P-384" -> "EC"; case "ML-KEM-768" -> "ML-KEM"; default -> "ML-DSA"; };
        if (p != null && fam.equals("X25519")) kfAlg = "X25519";
        PublicKey key;
        try {
          KeyFactory kf = p == null ? KeyFactory.getInstance(kfAlg) : KeyFactory.getInstance(kfAlg, p);
          key = kf.generatePublic(new X509EncodedKeySpec(unhex(field(c, "spki"))));
        } catch (Throwable e) { emit(reader, id, "\"load\": \"refused\", \"error\": \"" + esc(e) + "\""); continue; }
        try {
          switch (fam) {
            case "X25519", "P-256", "P-384" -> {
              String pk = field(priv.replace("\": {", "\": {\n"), "pkcs8");
              Matcher m = Pattern.compile("\"" + Pattern.quote(fam) + "\": \\{\"raw\": \"[^\"]*\", \"pkcs8\": \"([^\"]*)\"").matcher(priv);
              m.find();
              byte[] der = Base64.getDecoder().decode(m.group(1));
              String ka = fam.equals("X25519") ? (p == null ? "XDH" : "X25519") : "ECDH";
              KeyFactory kf = p == null ? KeyFactory.getInstance(kfAlg) : KeyFactory.getInstance(kfAlg, p);
              PrivateKey sk = kf.generatePrivate(new PKCS8EncodedKeySpec(der));
              KeyAgreement ag = p == null ? KeyAgreement.getInstance(ka) : KeyAgreement.getInstance(ka, p);
              try { ag.init(sk); ag.doPhase(key, true); emit(reader, id, "\"load\": \"ok\", \"use\": \"secret\", \"value\": \"" + hex(ag.generateSecret()) + "\""); }
              catch (Throwable e) { emit(reader, id, "\"load\": \"ok\", \"use\": \"secret\", \"value\": null, \"error\": \"" + esc(e) + "\""); }
            }
            case "Ed25519", "ML-DSA-65" -> {
              Signature s = p == null ? Signature.getInstance(kfAlg) : Signature.getInstance(kfAlg, p);
              boolean ok;
              String err = "";
              try { s.initVerify(key); s.update(unhex(field(c, "message"))); ok = s.verify(unhex(field(c, "forged_signature"))); }
              catch (Throwable e) { ok = false; err = ", \"error\": \"" + esc(e) + "\""; }
              emit(reader, id, "\"load\": \"ok\", \"use\": \"verify\", \"value\": " + ok + err);
            }
            default -> {
              KEM kem = p == null ? KEM.getInstance("ML-KEM") : KEM.getInstance("ML-KEM", p);
              try {
                KEM.Encapsulated e = kem.newEncapsulator(key).encapsulate();
                emit(reader, id, "\"load\": \"ok\", \"use\": \"encaps\", \"value\": \"" + hex(e.key().getEncoded()) + "\", \"ciphertext\": \"" + hex(e.encapsulation()) + "\"");
              } catch (Throwable e) { emit(reader, id, "\"load\": \"ok\", \"use\": \"encaps\", \"value\": null, \"error\": \"" + esc(e) + "\""); }
            }
          }
        } catch (Throwable e) { emit(reader, id, "\"load\": \"ok\", \"use\": \"error\", \"error\": \"" + esc(e) + "\""); }
      }
    }
  }
}
