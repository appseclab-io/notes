// Oracle: reads every signed file again and rebuilds, for each SignerInfo, the row truth.tsv
// says Make.java wrote: signer, signature-algorithm OID, digest OID, issuing CA, and the TSA
// whose token is attached. A row only counts when the signature verifies against doc.txt,
// the certificate verifies under that CA, and the token verifies under the TSA with an imprint
// equal to the SHA-512 of the signature. Files must match truth.tsv row for row, count included.
// PDFs (PAdES) are read signature dictionary by signature dictionary with PDFBox.
//   java -cp bcprov:bcpkix:bcutil:pdfbox:pdfbox-io:fontbox:commons-logging Oracle.java files truth.tsv
import java.nio.file.*; import java.security.*; import java.security.cert.X509Certificate; import java.util.*;
import org.bouncycastle.asn1.ASN1ObjectIdentifier; import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter; import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder; import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder; import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.util.io.pem.PemReader;
public class Oracle {
  static final ASN1ObjectIdentifier TST = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.14");
  static X509Certificate load(Path p) throws Exception {
    try (PemReader r = new PemReader(new java.io.FileReader(p.toFile()))) {
      return new JcaX509CertificateConverter().setProvider("BC").getCertificate(new X509CertificateHolder(r.readPemObject().getContent()));
    }
  }
  // RFC 5752, section 4.6: a SignerInfo with the multiple-signatures attribute must carry one value per other
  // SignerInfo of the signer, and each value's hash must equal the hash, with that value's algID, of another SignerInfo's
  // signedAttrs with every SignAttrsHash.hash set to a zero-length octet string. Returns "-" without the
  // attribute, else "ms:<values>/<SignerInfos present less one>:<values that match a SignerInfo present>". A value
  // matches only when its algID is this SignerInfo's digest and its bodyHashAlg and signAlg are the other's.
  // All SignerInfos of a file are taken as one signer: the lab's m files give them one rfc822Name.
  static final ASN1ObjectIdentifier MULTI = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.51");
  static org.bouncycastle.asn1.ASN1Set zeroed(org.bouncycastle.asn1.ASN1Set attrs) {
    org.bouncycastle.asn1.ASN1EncodableVector out = new org.bouncycastle.asn1.ASN1EncodableVector();
    for (var e : attrs) {
      var a = org.bouncycastle.asn1.cms.Attribute.getInstance(e);
      if (!a.getAttrType().equals(MULTI)) { out.add(a); continue; }
      org.bouncycastle.asn1.ASN1EncodableVector vals = new org.bouncycastle.asn1.ASN1EncodableVector();
      for (var v : a.getAttrValues()) {
        var q = org.bouncycastle.asn1.ASN1Sequence.getInstance(v);
        var h = org.bouncycastle.asn1.ASN1Sequence.getInstance(q.getObjectAt(2));
        org.bouncycastle.asn1.ASN1EncodableVector nq = new org.bouncycastle.asn1.ASN1EncodableVector();
        for (int i = 0; i < q.size(); i++) nq.add(i == 2 ? new org.bouncycastle.asn1.DERSequence(new org.bouncycastle.asn1.ASN1Encodable[] { h.getObjectAt(0), new org.bouncycastle.asn1.DEROctetString(new byte[0]) }) : q.getObjectAt(i));
        vals.add(new org.bouncycastle.asn1.DERSequence(nq));
      }
      out.add(new org.bouncycastle.asn1.cms.Attribute(MULTI, new org.bouncycastle.asn1.DERSet(vals)));
    }
    return new org.bouncycastle.asn1.DERSet(out);
  }
  static String multi(CMSSignedData sd, SignerInformation si) throws Exception {
    var at = si.getSignedAttributes();
    var a = at == null ? null : at.get(MULTI);
    if (a == null) return "-";
    var all = sd.getSignerInfos().getSigners();
    int matched = 0;
    for (var v : a.getAttrValues()) {
      var h = org.bouncycastle.asn1.ASN1Sequence.getInstance(org.bouncycastle.asn1.ASN1Sequence.getInstance(v).getObjectAt(2));
      String alg = org.bouncycastle.asn1.x509.AlgorithmIdentifier.getInstance(h.getObjectAt(0)).getAlgorithm().getId();
      byte[] want = org.bouncycastle.asn1.ASN1OctetString.getInstance(h.getObjectAt(1)).getOctets();
      var q = org.bouncycastle.asn1.ASN1Sequence.getInstance(v);
      String body = org.bouncycastle.asn1.x509.AlgorithmIdentifier.getInstance(q.getObjectAt(0)).getAlgorithm().getId();
      String sign = org.bouncycastle.asn1.x509.AlgorithmIdentifier.getInstance(q.getObjectAt(1)).getAlgorithm().getId();
      // algID must be this SignerInfo's digest (section 3)
      if (!alg.equals(si.getDigestAlgOID())) continue;
      for (SignerInformation o : all) {
        if (o == si) continue;
        // bodyHashAlg and signAlg must be the pointed SignerInfo's digest and signature algorithms
        if (!body.equals(o.getDigestAlgOID()) || !sign.equals(o.getEncryptionAlgOID())) continue;
        byte[] enc = zeroed(o.toASN1Structure().getAuthenticatedAttributes()).getEncoded("DER");
        if (Arrays.equals(want, MessageDigest.getInstance(alg, "BC").digest(enc))) { matched++; break; }
      }
    }
    return "ms:" + a.getAttrValues().size() + "/" + (all.size() - 1) + ":" + matched;
  }
  @SuppressWarnings("unchecked")
  public static void main(String[] a) throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    Path dir = Paths.get(a[0]);
    byte[] doc = Files.readAllBytes(dir.resolve("signatures/doc.txt"));
    Map<String, X509Certificate> cas = new LinkedHashMap<>();
    for (String n : List.of("ca-classic-p384", "ca-pq-mldsa87")) cas.put(n, load(dir.resolve("certs/" + n + ".crt")));
    Map<String, X509Certificate> tsas = new LinkedHashMap<>();
    for (String n : List.of("tsa-p256", "tsa-mldsa65", "tsa-slhdsa-sha2-128s")) tsas.put(n, load(dir.resolve("certs/" + n + ".crt")));
    Map<String, List<String>> want = new TreeMap<>(), got = new TreeMap<>();
    List<String> lines = Files.readAllLines(Paths.get(a[1]));
    for (String l : lines.subList(1, lines.size())) {
      String[] f = l.split("\t", 2);
      want.computeIfAbsent(f[0], k -> new ArrayList<>());
      if (!f[1].startsWith("-\t")) want.get(f[0]).add(f[1]);
    }
    int bad = 0, n = 0;
    // every .p7s on disk must be in truth.tsv, and every file in truth.tsv on disk
    try (var ls = Files.list(dir.resolve("signatures"))) {
      for (Path p : (Iterable<Path>) ls::iterator) { String f = p.getFileName().toString();
        if (f.endsWith(".p7s") && !want.containsKey(f)) { System.out.println(f + " is not in truth.tsv: DIFFER"); bad++; } }
    }
    try (var ls = Files.list(dir.resolve("pdf"))) {
      for (Path p : (Iterable<Path>) ls::iterator) { String f = p.getFileName().toString();
        if (f.endsWith(".pdf") && !want.containsKey(f)) { System.out.println(f + " is not in truth.tsv: DIFFER"); bad++; } }
    }
    for (String file : want.keySet()) {
      if (!Files.exists(dir.resolve((file.endsWith(".pdf") ? "pdf/" : "signatures/") + file))) { System.out.println(file + " is missing: DIFFER"); bad++; continue; }
      List<CMSSignedData> sds = new ArrayList<>();
      List<String> rows = new ArrayList<>();
      if (file.endsWith(".pdf")) {
        // PAdES: one CMS per signature dictionary, over the bytes its ByteRange names. Each one
        // must be ETSI.CAdES.detached, have an M entry, leave out exactly its Contents, carry
        // signing-certificate-v2 and no signing-time; the last must cover the whole file but its own Contents.
        byte[] pdf = Files.readAllBytes(dir.resolve("pdf/" + file));
        try (var d = org.apache.pdfbox.Loader.loadPDF(pdf)) {
          long last = -1;
          for (var sig : d.getSignatureDictionaries()) {
            if (!"ETSI.CAdES.detached".equals(sig.getSubFilter())) rows.add("SUBFILTER " + sig.getSubFilter());
            int[] br = sig.getByteRange(); last = Math.max(last, (long) br[2] + br[3]);
            // item k: the only bytes left out are the Contents hex string, <...>
            if (br[0] != 0 || pdf[br[1]] != '<' || pdf[br[2] - 1] != '>') rows.add("BYTERANGE-GAP-IS-NOT-CONTENTS");
            if (sig.getSignDate() == null) rows.add("NO-M-ENTRY");
            // Contents is zero-padded to its reserved size: read the first DER object only
            var ci = org.bouncycastle.asn1.cms.ContentInfo.getInstance(new org.bouncycastle.asn1.ASN1InputStream(sig.getContents()).readObject());
            sds.add(new CMSSignedData(new CMSProcessableByteArray(sig.getSignedContent(pdf)), ci));
          }
          if (last != -1 && last != pdf.length) rows.add("LAST-SIGNATURE-DOES-NOT-COVER-THE-FILE");
        }
      } else {
        sds.add(new CMSSignedData(new CMSProcessableByteArray(doc), Files.readAllBytes(dir.resolve("signatures/" + file))));
      }
      for (CMSSignedData sd : sds)
      for (SignerInformation si : sd.getSignerInfos().getSigners()) {
        n++;
        X509CertificateHolder h = (X509CertificateHolder) sd.getCertificates().getMatches(si.getSID()).iterator().next();
        boolean sigOk = si.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(h));
        String issuer = "NONE";
        for (var e : cas.entrySet()) {
          try { if (h.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(e.getValue()))) issuer = e.getKey(); } catch (Exception x) {}
        }
        String ts = "-";
        var ua = si.getUnsignedAttributes();
        if (ua != null && ua.get(TST) != null) {
          TimeStampToken t = new TimeStampToken(org.bouncycastle.asn1.cms.ContentInfo.getInstance(ua.get(TST).getAttrValues().getObjectAt(0)));
          ts = "BAD-TOKEN";
          for (var e : tsas.entrySet()) {
            try { t.validate(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(e.getValue())); ts = e.getKey() + "@" + t.getTimeStampInfo().getGenTime().toInstant(); break; } catch (Exception x) {}
          }
          if (!Arrays.equals(t.getTimeStampInfo().getMessageImprintDigest(), MessageDigest.getInstance("SHA-512").digest(si.getSignature()))) ts = "BAD-IMPRINT";
        }
        String cn = h.getSubject().toString().replaceAll("^CN=([^,]+),.*", "$1");
        String row = cn + "\t" + si.getEncryptionAlgOID() + "\t" + si.getDigestAlgOID() + "\t" + issuer + "\t" + ts;
        row += "\t" + multi(sd, si);
        if (!sigOk) row += "\tSIGNATURE-FAILS";
        if (file.endsWith(".pdf")) {
          // PAdES baseline (EN 319 142-1, 6.3 e, f, g): signing-certificate-v2 naming this certificate, no signing-time
          var at = si.getSignedAttributes();
          var scv2 = at == null ? null : at.get(org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_aa_signingCertificateV2);
          boolean scOk = scv2 != null && java.util.Arrays.equals(
              org.bouncycastle.asn1.ess.SigningCertificateV2.getInstance(scv2.getAttrValues().getObjectAt(0)).getCerts()[0].getCertHash(),
              MessageDigest.getInstance("SHA-256").digest(h.getEncoded()));
          if (!scOk) row += "\tNO-SIGNING-CERTIFICATE-V2";
          if (at != null && at.get(org.bouncycastle.asn1.cms.CMSAttributes.signingTime) != null) row += "\tSIGNING-TIME-PRESENT";
        }
        rows.add(row);
      }
      got.put(file, rows);
      List<String> w = new ArrayList<>(want.get(file)), g = new ArrayList<>(rows);
      Collections.sort(w); Collections.sort(g);
      boolean same = w.equals(g);
      if (!same) bad++;
      System.out.printf("%-34s %d SignerInfo(s) %s%n", file, rows.size(), same ? "match truth" : "DIFFER");
      for (String r : rows) System.out.println("    " + r.replace('\t', ' '));
      if (!same) for (String r : w) System.out.println("  want " + r.replace('\t', ' '));
    }
    System.out.println(n + " SignerInfos in " + want.size() + " files, " + bad + " files differ from truth.tsv");
    if (bad > 0) System.exit(1);
  }
}
