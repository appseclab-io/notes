// Composite ML-DSA (RFC 10073 / RFC 10082) or independent parallel signatures
// (RFC 5652 SignerInfos side by side) over the same content, with and without the RFC 5752 multiple-signatures
// attribute, plus copies with one of those signatures stripped, mixed digests, and one hash corrupted.
// No lab number goes into the generated files, so renumbering the lab does not change them.
// Builds two CAs, three TSAs (ECDSA, ML-DSA, SLH-DSA), the end-entity certificates, fifteen detached
// CMS SignedData files over doc.txt and six PDFs (each set with one unsigned control), and writes truth.json and
// truth.tsv, the ground truth the oracle and each CBOM are compared with.
//   java -cp bcprov:bcpkix:bcutil Make.java files
import java.io.*; import java.math.BigInteger; import java.nio.file.*; import java.security.*;
import java.security.cert.X509Certificate; import java.util.*;
import org.bouncycastle.asn1.*; import org.bouncycastle.asn1.cms.*; import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*; import org.bouncycastle.cert.*; import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cms.*; import org.bouncycastle.cms.jcajce.*; import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.*; import org.bouncycastle.operator.jcajce.*; import org.bouncycastle.tsp.*;
import org.bouncycastle.util.Store; import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

public class Make {
  static Path out; static long serial = 1; static Date nb = new Date(1796083200000L), na = new Date(1985472000000L); // 2026-12-01 .. 2032-12-01
  record Id(String name, KeyPair kp, X509Certificate cert, String sigAlg, String ca) {}
  static Map<String,Object> truth = new LinkedHashMap<>();
  static StringBuilder tsv = new StringBuilder("file\tsigner\tsignature_oid\tdigest_oid\tissuer\ttimestamp\tmultiple_signatures\n");

  static KeyPair kp(String alg) throws Exception {
    KeyPairGenerator g;
    if (alg.equals("EC-P256")) { g = KeyPairGenerator.getInstance("EC","BC"); g.initialize(new java.security.spec.ECGenParameterSpec("P-256")); }
    else if (alg.equals("EC-P384")) { g = KeyPairGenerator.getInstance("EC","BC"); g.initialize(new java.security.spec.ECGenParameterSpec("P-384")); }
    else g = KeyPairGenerator.getInstance(alg,"BC");
    return g.generateKeyPair();
  }
  static String san; // when set, the next end-entity certificate carries this rfc822Name
  static X509Certificate cert(String cn, PublicKey pub, Id issuer, KeyPair self, String selfAlg, boolean ca, boolean tsa) throws Exception {
    X500Name sub = new X500Name("CN=" + cn + ",O=AppSecLab composite-or-parallel lab");
    X500Name iss = issuer == null ? sub : X500Name.getInstance(issuer.cert.getSubjectX500Principal().getEncoded());
    JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(iss, BigInteger.valueOf(serial++), nb, na, sub, pub);
    JcaX509ExtensionUtils u = new JcaX509ExtensionUtils();
    b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
    b.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
    b.addExtension(Extension.subjectKeyIdentifier, false, u.createSubjectKeyIdentifier(pub));
    if (issuer != null) b.addExtension(Extension.authorityKeyIdentifier, false, u.createAuthorityKeyIdentifier(issuer.cert));
    if (tsa) b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
    if (san != null && !ca) b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.rfc822Name, san)));
    ContentSigner s = new JcaContentSignerBuilder(issuer == null ? selfAlg : issuer.sigAlg).setProvider("BC").build(issuer == null ? self.getPrivate() : issuer.kp.getPrivate());
    return new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(s));
  }
  static void pem(String file, Object o) throws Exception {
    try (JcaPEMWriter w = new JcaPEMWriter(new FileWriter(out.resolve(file).toFile()))) { w.writeObject(o); }
  }
  static Id ca(String name, String keyAlg, String sigAlg) throws Exception {
    KeyPair k = kp(keyAlg); X509Certificate c = cert(name, k.getPublic(), null, k, sigAlg, true, false);
    pem("certs/" + name + ".crt", c); return new Id(name, k, c, sigAlg, name);
  }
  static Id ee(String name, String keyAlg, String sigAlg, Id ca, boolean tsa) throws Exception {
    KeyPair k = kp(keyAlg); X509Certificate c = cert(name, k.getPublic(), ca, null, null, false, tsa);
    pem("certs/" + name + ".crt", c); return new Id(name, k, c, sigAlg, ca.name);
  }

  static Id tsa;
  // One signer: an identity, the digest the SignerInfo names, and whether a TSA token is added.
  // stampBy: the TSA whose RFC 3161 token is added to this SignerInfo, or null for none
  record Signer(Id id, String digest, Id stampBy) {
    Signer(Id id, String digest, boolean timestamp) { this(id, digest, timestamp ? tsa : null); }
  }
  static Id tsaMl, tsaSlh;

  static void signed(String file, String construction, byte[] doc, Signer... signers) throws Exception {
    List<Object> tSigners = new ArrayList<>();
    CMSSignedData sd = cms(doc, file, tSigners, false, signers);
    Files.write(out.resolve("signatures/" + file), sd.getEncoded("DER"));
    Map<String,Object> e = new LinkedHashMap<>(); e.put("construction", construction); e.put("signer_infos", signers.length); e.put("signers", tSigners);
    truth.put("signatures/" + file, e);
  }

  // One detached CMS SignedData over content, one SignerInfo per signer, with the time-stamp tokens asked for.
  // pades: the signed attributes PAdES baseline asks for (EN 319 142-1): signing-certificate-v2 present,
  // signing-time absent (the time is the signature dictionary's M entry).
  static CMSSignedData cms(byte[] content, String file, List<Object> tSigners, boolean pades, Signer... signers) throws Exception {
    CMSSignedDataGenerator g = new CMSSignedDataGenerator();
    List<X509Certificate> certs = new ArrayList<>();
    for (Signer s : signers) {
      String alg = s.id.sigAlg;
      // classical algorithms name their digest; ML-DSA, SLH-DSA and composite use the SignerInfo digest separately
      String jca = alg.equals("ECDSA") ? s.digest.replace("-", "") + "withECDSA" : alg;
      ContentSigner cs = new JcaContentSignerBuilder(jca).setProvider("BC").build(s.id.kp.getPrivate());
      DigestCalculatorProvider dp = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
      JcaSignerInfoGeneratorBuilder sb = new JcaSignerInfoGeneratorBuilder(dp);
      if (!alg.equals("ECDSA")) sb.setContentDigest(new DefaultDigestAlgorithmIdentifierFinder().find(s.digest));
      if (pades) sb.setSignedAttributeGenerator(padesAttributes(s.id.cert));
      g.addSignerInfoGenerator(sb.build(cs, s.id.cert));
      certs.add(s.id.cert);
      Map<String,Object> t = new LinkedHashMap<>();
      t.put("signer", s.id.name); t.put("certificate_key", keyName(s.id)); t.put("signature_algorithm", jca); t.put("signature_oid", cs.getAlgorithmIdentifier().getAlgorithm().getId());
      t.put("digest", s.digest); t.put("digest_oid", new DefaultDigestAlgorithmIdentifierFinder().find(s.digest).getAlgorithm().getId()); t.put("issuer", s.id.ca); t.put("timestamp", s.stampBy != null ? s.stampBy.name : null);
      tSigners.add(t);
      tsv.append(file).append('\t').append(s.id.name).append('\t').append(t.get("signature_oid")).append('\t').append(t.get("digest_oid")).append('\t').append(s.id.ca).append('\t').append(s.stampBy != null ? s.stampBy.name + "@2026-12-02T00:00:00Z" : "-").append("\t-\n");
    }
    g.addCertificates(new JcaCertStore(certs));
    CMSSignedData sd = g.generate(new CMSProcessableByteArray(content), false);
    // add one RFC 3161 token per signer that asks for it (id-aa-signatureTimeStampToken, 1.2.840.113549.1.9.16.2.14)
    List<SignerInformation> withTs = new ArrayList<>();
    for (SignerInformation si : sd.getSignerInfos().getSigners()) {
      Id by = null; for (Signer s : signers) if (s.stampBy != null && s.id.cert.getSerialNumber().equals(si.getSID().getSerialNumber())) by = s.stampBy;
      if (by == null) { withTs.add(si); continue; }
      TimeStampToken tok = stamp(si.getSignature(), by);
      ASN1EncodableVector v = new ASN1EncodableVector();
      v.add(new org.bouncycastle.asn1.cms.Attribute(PKCSObjectIdentifiers_id_aa_signatureTimeStampToken, new DERSet(ContentInfo.getInstance(tok.getEncoded()))));
      withTs.add(SignerInformation.replaceUnsignedAttributes(si, new org.bouncycastle.asn1.cms.AttributeTable(v)));
    }
    return CMSSignedData.replaceSigners(sd, new SignerInformationStore(withTs));
  }
  // RFC 5752: every SignerInfo carries a signed multiple-signatures attribute
  // (id-aa-multipleSignatures, 1.2.840.113549.1.9.16.2.51) with one value per other SignerInfo:
  // that SignerInfo's digest and signature algorithms and the hash of its signedAttrs, computed with
  // this SignerInfo's digest while every SignAttrsHash.hash is still a zero-length octet string
  // (section 4.4.1). Two passes: the first gives the signedAttrs with empty hashes, the second
  // fills them in. signing-time is fixed so both passes give the same attributes.
  static final ASN1ObjectIdentifier MULTI = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.51");
  static CMSSignedData multiPass(byte[] content, Signer[] signers, Map<BigInteger,byte[]> attrs, Id corrupt) throws Exception {
    CMSSignedDataGenerator g = new CMSSignedDataGenerator();
    List<X509Certificate> certs = new ArrayList<>();
    DefaultDigestAlgorithmIdentifierFinder df = new DefaultDigestAlgorithmIdentifierFinder();
    ContentSigner[] cs = new ContentSigner[signers.length];
    for (int i = 0; i < signers.length; i++) {
      String alg = signers[i].id.sigAlg;
      cs[i] = new JcaContentSignerBuilder(alg.equals("ECDSA") ? signers[i].digest.replace("-", "") + "withECDSA" : alg).setProvider("BC").build(signers[i].id.kp.getPrivate());
    }
    for (int i = 0; i < signers.length; i++) {
      Signer s = signers[i];
      AlgorithmIdentifier mine = df.find(s.digest);
      ASN1EncodableVector values = new ASN1EncodableVector();
      for (int j = 0; j < signers.length; j++) {
        if (j == i) continue;
        byte[] other = attrs == null ? null : attrs.get(signers[j].id.cert.getSerialNumber());
        byte[] h = other == null ? new byte[0] : MessageDigest.getInstance(mine.getAlgorithm().getId(), "BC").digest(other);
        // corrupt: the first value of this signer gets one hash byte flipped before signing
        if (other != null && s.id == corrupt && values.size() == 0) h[0] ^= 1;
        values.add(new DERSequence(new ASN1Encodable[] { df.find(signers[j].digest), cs[j].getAlgorithmIdentifier(),
            new DERSequence(new ASN1Encodable[] { mine, new DEROctetString(h) }) }));
      }
      ASN1EncodableVector at = new ASN1EncodableVector();
      at.add(new org.bouncycastle.asn1.cms.Attribute(CMSAttributes.signingTime, new DERSet(new org.bouncycastle.asn1.cms.Time(new Date(1796169600000L)))));
      at.add(new org.bouncycastle.asn1.cms.Attribute(MULTI, new DERSet(values)));
      DigestCalculatorProvider dp = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
      JcaSignerInfoGeneratorBuilder sb = new JcaSignerInfoGeneratorBuilder(dp);
      if (!s.id.sigAlg.equals("ECDSA")) sb.setContentDigest(mine);
      sb.setSignedAttributeGenerator(new DefaultSignedAttributeTableGenerator(new org.bouncycastle.asn1.cms.AttributeTable(at)));
      g.addSignerInfoGenerator(sb.build(cs[i], s.id.cert));
      certs.add(s.id.cert);
    }
    g.addCertificates(new JcaCertStore(certs));
    return g.generate(new CMSProcessableByteArray(content), false);
  }
  // drop: the signer whose SignerInfo is stripped after signing (null for none); its certificate stays.
  static void signedMulti(String file, String construction, byte[] doc, Id drop, Id corrupt, Signer... signers) throws Exception {
    Map<BigInteger,byte[]> attrs = new HashMap<>();
    for (SignerInformation si : multiPass(doc, signers, null, null).getSignerInfos().getSigners()) attrs.put(si.getSID().getSerialNumber(), si.getEncodedSignedAttributes());
    CMSSignedData sd = multiPass(doc, signers, attrs, corrupt);
    if (drop != null) {
      List<SignerInformation> keep = new ArrayList<>();
      for (SignerInformation si : sd.getSignerInfos().getSigners()) if (!si.getSID().getSerialNumber().equals(drop.cert.getSerialNumber())) keep.add(si);
      sd = CMSSignedData.replaceSigners(sd, new SignerInformationStore(keep));
    }
    Files.write(out.resolve("signatures/" + file), sd.getEncoded("DER"));
    int present = sd.getSignerInfos().size(), values = signers.length - 1;
    List<Object> tSigners = new ArrayList<>();
    for (Signer s : signers) {
      if (drop != null && s.id == drop) continue;
      String jca = s.id.sigAlg.equals("ECDSA") ? s.digest.replace("-", "") + "withECDSA" : s.id.sigAlg;
      String sigOid = new JcaContentSignerBuilder(jca).setProvider("BC").build(s.id.kp.getPrivate()).getAlgorithmIdentifier().getAlgorithm().getId();
      String digOid = new DefaultDigestAlgorithmIdentifierFinder().find(s.digest).getAlgorithm().getId();
      // values in the attribute / SignerInfos present less one / values whose hash matches a SignerInfo present
      String ms = "ms:" + values + "/" + (present - 1) + ":" + (present - 1 - (s.id == corrupt ? 1 : 0));
      Map<String,Object> t = new LinkedHashMap<>();
      t.put("signer", s.id.name); t.put("certificate_key", keyName(s.id)); t.put("signature_algorithm", jca); t.put("signature_oid", sigOid);
      t.put("digest", s.digest); t.put("digest_oid", digOid); t.put("issuer", s.id.ca); t.put("timestamp", null);
      t.put("multiple_signatures_values", values); t.put("multiple_signatures_complete", values == present - 1 && s.id != corrupt);
      tSigners.add(t);
      tsv.append(file).append('\t').append(s.id.name).append('\t').append(sigOid).append('\t').append(digOid).append('\t').append(s.id.ca).append("\t-\t").append(ms).append('\n');
    }
    Map<String,Object> e = new LinkedHashMap<>(); e.put("construction", construction); e.put("signer_infos", present); e.put("signers", tSigners);
    if (drop != null) e.put("stripped", drop.name);
    if (corrupt != null) e.put("corrupted_hash_in", corrupt.name);
    truth.put("signatures/" + file, e);
  }
  static CMSAttributeTableGenerator padesAttributes(X509Certificate cert) throws Exception {
    byte[] h = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
    org.bouncycastle.asn1.cms.Attribute scv2 = new org.bouncycastle.asn1.cms.Attribute(
        org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers.id_aa_signingCertificateV2,
        new DERSet(new org.bouncycastle.asn1.ess.SigningCertificateV2(new org.bouncycastle.asn1.ess.ESSCertIDv2(h))));
    DefaultSignedAttributeTableGenerator base = new DefaultSignedAttributeTableGenerator(new org.bouncycastle.asn1.cms.AttributeTable(scv2));
    return params -> base.getAttributes(params).remove(CMSAttributes.signingTime);
  }

  // A PDF signed once per signer, each signature an incremental update over the previous revision (PAdES).
  static byte[] basePdf;
  static void pdf(String file, String construction, Signer... signers) throws Exception {
    byte[] cur = basePdf; List<Object> tSigners = new ArrayList<>();
    for (Signer s : signers) {
      try (org.apache.pdfbox.pdmodel.PDDocument d = org.apache.pdfbox.Loader.loadPDF(cur);
           org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions o = new org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureOptions()) {
        var sig = new org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature();
        sig.setFilter(org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature.FILTER_ADOBE_PPKLITE);
        sig.setSubFilter(org.apache.pdfbox.cos.COSName.getPDFName("ETSI.CAdES.detached"));
        sig.setName(s.id.name);
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC")); c.setTimeInMillis(1796169600000L); sig.setSignDate(c);
        o.setPreferredSignatureSize(90000);
        d.addSignature(sig, o);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        var ext = d.saveIncrementalForExternalSigning(bo);
        byte[] content = ext.getContent().readAllBytes();
        ext.setSignature(cms(content, file, tSigners, true, s).getEncoded("DER"));
        cur = bo.toByteArray();
      }
    }
    Files.write(out.resolve("pdf/" + file), cur);
    Map<String,Object> e = new LinkedHashMap<>(); e.put("construction", construction); e.put("signer_infos", signers.length); e.put("signers", tSigners);
    truth.put("pdf/" + file, e);
    if (signers.length == 0) tsv.append(file).append("\t-\t-\t-\t-\t-\n");
  }
  static byte[] onePagePdf(String text) throws Exception {
    try (org.apache.pdfbox.pdmodel.PDDocument d = new org.apache.pdfbox.pdmodel.PDDocument()) {
      var page = new org.apache.pdfbox.pdmodel.PDPage(); d.addPage(page);
      try (var cs = new org.apache.pdfbox.pdmodel.PDPageContentStream(d, page)) {
        cs.beginText(); cs.setFont(new org.apache.pdfbox.pdmodel.font.PDType1Font(org.apache.pdfbox.pdmodel.font.Standard14Fonts.FontName.HELVETICA), 12);
        cs.newLineAtOffset(72, 720); cs.showText(text); cs.endText();
      }
      d.getDocumentInformation().setCreationDate(new GregorianCalendar(2026, 11, 1));
      d.setDocumentId(30L);
      ByteArrayOutputStream bo = new ByteArrayOutputStream(); d.save(bo); return bo.toByteArray();
    }
  }
  static final ASN1ObjectIdentifier PKCSObjectIdentifiers_id_aa_signatureTimeStampToken = new ASN1ObjectIdentifier("1.2.840.113549.1.9.16.2.14");
  static TimeStampToken stamp(byte[] sig, Id by) throws Exception {
    byte[] h = MessageDigest.getInstance("SHA-512").digest(sig);
    TimeStampRequest req = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA512, h);
    DigestCalculator sha256 = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build().get(new AlgorithmIdentifier(org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256));
    TimeStampTokenGenerator tg = new TimeStampTokenGenerator(new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build(by.sigAlg.equals("ECDSA") ? "SHA256withECDSA" : by.sigAlg, by.kp.getPrivate(), by.cert), sha256, new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.30.1"));
    tg.addCertificates(new JcaCertStore(List.of(by.cert)));
    return tg.generate(req, BigInteger.valueOf(serial++), new Date(1796169600000L)); // 2026-12-02T00:00Z, the same time for every token
  }
  static String keyName(Id id) {
    return SubjectPublicKeyInfo.getInstance(id.kp.getPublic().getEncoded()).getAlgorithm().getAlgorithm().getId();
  }

  public static void main(String[] a) throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    out = Paths.get(a.length > 0 ? a[0] : "files");
    Files.createDirectories(out.resolve("certs")); Files.createDirectories(out.resolve("signatures")); Files.createDirectories(out.resolve("pdf"));
    byte[] doc = "AppSecLab composite-or-parallel lab: one contract, signed several ways.\n".getBytes("UTF-8");
    Files.write(out.resolve("signatures/doc.txt"), doc);
    Id caC = ca("ca-classic-p384", "EC-P384", "SHA384withECDSA");
    Id caQ = ca("ca-pq-mldsa87", "ML-DSA-87", "ML-DSA-87");
    tsa = ee("tsa-p256", "EC-P256", "ECDSA", caC, true);
    // two more TSAs, one per post-quantum family: lattice (ML-DSA) and hash-based (SLH-DSA)
    tsaMl = ee("tsa-mldsa65", "ML-DSA-65", "ML-DSA-65", caQ, true);
    tsaSlh = ee("tsa-slhdsa-sha2-128s", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", caQ, true);
    Id comp65 = ee("ee-composite-mldsa65-p256", "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P256-SHA512", caQ, false);
    Id comp87 = ee("ee-composite-mldsa87-p384", "MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512", caQ, false);
    Id ecQ = ee("ee-ecdsa-p256-by-pq-ca", "EC-P256", "ECDSA", caQ, false);
    Id ecC = ee("ee-ecdsa-p256-by-classic-ca", "EC-P256", "ECDSA", caC, false);
    Id ml = ee("ee-mldsa65", "ML-DSA-65", "ML-DSA-65", caQ, false);
    Id mlC = ee("ee-mldsa65-by-classic-ca", "ML-DSA-65", "ML-DSA-65", caC, false);
    Id slh = ee("ee-slhdsa-sha2-128s", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", caQ, false);
    Id slhC = ee("ee-slhdsa-sha2-128s-by-classic-ca", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", caC, false);

    { // control: the three certificates of p3, in a SignedData with no SignerInfo
      CMSSignedDataGenerator g = new CMSSignedDataGenerator();
      g.addCertificates(new JcaCertStore(List.of(ecQ.cert, ml.cert, slh.cert)));
      Files.write(out.resolve("signatures/x1-certs-only.p7s"), g.generate(new CMSProcessableByteArray(doc), false).getEncoded("DER"));
      Map<String,Object> e = new LinkedHashMap<>(); e.put("construction", "control: three certificates, no signature"); e.put("signer_infos", 0); e.put("signers", new ArrayList<>());
      e.put("certificates", List.of(ecQ.name, ml.name, slh.name)); truth.put("signatures/x1-certs-only.p7s", e);
      tsv.append("x1-certs-only.p7s\t-\t-\t-\t-\t-\t-\n");
    }
    signed("s1-ecdsa.p7s", "single classical", doc, new Signer(ecC, "SHA-256", false));
    signed("s2-mldsa65.p7s", "single ML-DSA", doc, new Signer(ml, "SHA-512", false));
    signed("c1-composite-mldsa65-p256.p7s", "composite (RFC 10082)", doc, new Signer(comp65, "SHA-512", false));
    signed("c2-composite-mldsa87-p384.p7s", "composite (RFC 10082)", doc, new Signer(comp87, "SHA-512", false));
    signed("c3-composite-ts.p7s", "composite (RFC 10082), timestamped", doc, new Signer(comp65, "SHA-512", true));
    signed("p1-ecdsa-mldsa-same-ca.p7s", "parallel, 2 SignerInfos, same CA, same digest", doc,
        new Signer(ecQ, "SHA-512", false), new Signer(ml, "SHA-512", false));
    signed("p2-ecdsa-mldsa-two-cas.p7s", "parallel, 2 SignerInfos, different CAs and digests", doc,
        new Signer(ecC, "SHA-256", false), new Signer(ml, "SHA-512", false));
    signed("p3-three-same-ca-ts.p7s", "parallel, 3 SignerInfos, same CA, same digest, same TSA", doc,
        new Signer(ecQ, "SHA-512", true), new Signer(ml, "SHA-512", true), new Signer(slh, "SHA-512", true));
    // timestamps from another family than the signature they protect
    signed("p5-three-diverse-ts.p7s", "parallel, 3 SignerInfos, same CA, timestamps from a TSA of another family", doc,
        new Signer(ecQ, "SHA-512", tsaSlh), new Signer(ml, "SHA-512", tsaSlh), new Signer(slh, "SHA-512", tsaMl));
    // RFC 5752 speaks of one signer's signatures and lets the application match identities (section 5.2):
    // three certificates, one per algorithm, that share one rfc822Name, so the three SignerInfos are one signer.
    san = "signer@composite-or-parallel.invalid";
    Id ecS = ee("ee-ecdsa-p256-one-signer", "EC-P256", "ECDSA", caQ, false);
    Id mlS = ee("ee-mldsa65-one-signer", "ML-DSA-65", "ML-DSA-65", caQ, false);
    Id slhS = ee("ee-slhdsa-sha2-128s-one-signer", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", caQ, false);
    san = null;
    signedMulti("m1-three-multiple-signatures.p7s", "parallel, one signer, 3 SignerInfos bound by the RFC 5752 multiple-signatures attribute", doc, null, null,
        new Signer(ecS, "SHA-512", false), new Signer(mlS, "SHA-512", false), new Signer(slhS, "SHA-512", false));
    signedMulti("m2-one-signature-stripped.p7s", "m1 with the SLH-DSA SignerInfo removed after signing (its certificate stays)", doc, slhS, null,
        new Signer(ecS, "SHA-512", false), new Signer(mlS, "SHA-512", false), new Signer(slhS, "SHA-512", false));
    signedMulti("m3-mixed-digests.p7s", "as m1, with SHA-256, SHA-512 and SHA-256 digests, so each value's algID must be its own SignerInfo's digest", doc, null, null,
        new Signer(ecS, "SHA-256", false), new Signer(mlS, "SHA-512", false), new Signer(slhS, "SHA-256", false));
    signedMulti("m4-one-hash-corrupted.p7s", "as m1, with one hash byte flipped in one value of the ECDSA SignerInfo before signing", doc, null, ecS,
        new Signer(ecS, "SHA-512", false), new Signer(mlS, "SHA-512", false), new Signer(slhS, "SHA-512", false));
    signed("p4-three-classic-ca.p7s", "parallel, 3 SignerInfos, one classical CA for all, mixed digests", doc,
        new Signer(ecC, "SHA-256", false), new Signer(mlC, "SHA-512", false), new Signer(slhC, "SHA-256", false));
    // PAdES: the same contract as a PDF, signed once (composite) or three times (incremental updates)
    basePdf = onePagePdf("AppSecLab composite-or-parallel lab: one contract, signed several ways.");
    pdf("pdf-x2-unsigned.pdf", "control: the PDF, no signature");
    pdf("pdf-s1-ecdsa.pdf", "PAdES, one classical signature", new Signer(ecC, "SHA-256", false));
    pdf("pdf-c1-composite-mldsa65-p256.pdf", "PAdES, one composite signature (RFC 10082)", new Signer(comp65, "SHA-512", false));
    pdf("pdf-p3-three-incremental-ts.pdf", "PAdES, three incremental signatures, same CA, same digest, same TSA",
        new Signer(ecQ, "SHA-512", true), new Signer(ml, "SHA-512", true), new Signer(slh, "SHA-512", true));
    pdf("pdf-p5-three-incremental-diverse-ts.pdf", "PAdES, three incremental signatures, timestamps from a TSA of another family",
        new Signer(ecQ, "SHA-512", tsaSlh), new Signer(ml, "SHA-512", tsaSlh), new Signer(slh, "SHA-512", tsaMl));
    pdf("pdf-p4-three-incremental-classic-ca.pdf", "PAdES, three incremental signatures, one classical CA, mixed digests",
        new Signer(ecC, "SHA-256", false), new Signer(mlC, "SHA-512", false), new Signer(slhC, "SHA-256", false));
    try (Writer w = new FileWriter(out.resolve("../truth.json").toFile())) { w.write(json(truth, "")); }
    Files.writeString(out.resolve("../truth.tsv"), tsv);
    System.out.println("wrote " + truth.size() + " files");
  }
  static String json(Object o, String ind) {
    if (o == null) return "null";
    if (o instanceof String s) return "\"" + s.replace("\"", "\\\"") + "\"";
    if (o instanceof Number || o instanceof Boolean) return o.toString();
    String in = ind + "  ";
    if (o instanceof Map<?,?> m) { StringJoiner j = new StringJoiner(",\n", "{\n", "\n" + ind + "}"); m.forEach((k, v) -> j.add(in + json(k.toString(), "") + ": " + json(v, in))); return j.toString(); }
    if (o instanceof List<?> l) { StringJoiner j = new StringJoiner(",\n", "[\n", "\n" + ind + "]"); l.forEach(v -> j.add(in + json(v, in))); return j.toString(); }
    return "\"" + o + "\"";
  }
}
