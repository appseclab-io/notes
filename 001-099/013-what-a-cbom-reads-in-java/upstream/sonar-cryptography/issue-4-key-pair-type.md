<!--
Posted on 29 Nov 2026 (00:25 UTC) as https://github.com/cbomkit/sonar-cryptography/issues/576
by the founder.
Seen in the scans of 25 Nov 2026 and left out of the three reports posted that day (issues 572 to 574).
Every count below comes from the three CBOMs of the lab: ../../cbom-sonar-app.json, ../../cbom-sonar-probe.json and
cbom-sonar-repro.json of this folder. The sources were read at tag 1.7.0 (d1d1b8f) and compared with main at 7755c8b
on 29 Nov 2026 (UTC): RelatedCryptoMaterialComponentBuilder.java is the same file; JavaKeyContextTranslator.java and
JcaKeyPairGeneratorGetInstance.java differ in the type of the context only.
On 29 Nov 2026 the tracker had no issue on this (searched: RelatedCryptoMaterialType, private-key, "key pair" type,
relatedCryptoMaterialProperties type), and 1.7.0 was the latest release.
Title and body below the line, as posted.
-->

**Title:** Java: key pairs found at `KeyPairGenerator.getInstance` are written as `secret-key`

---

### Versions

sonar-cryptography 1.7.0 on SonarQube Community Build 26.4.0, scanned with sonar-maven-plugin 5.9.0.7382 on Temurin JDK 27. Quality profile: Sonar way plus *Cryptographic Inventory (CBOM)*. The CBOM is CycloneDX 1.6. These are the scans of #572, #573 and #574, of 25 November 2026. 1.7.0 is still the latest release.

### What happens

Every entry of key material the plugin writes at `java.security.KeyPairGenerator.getInstance(…)` has the type `secret-key`. This method is enough:

```java
static KeyPair signingKey() throws Exception {
    KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
    rsa.initialize(2048);
    return rsa.generateKeyPair();
}
```

The component the plugin wrote for it:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "2597af13-2ec2-42dd-8999-b26d61399fe5",
  "name": "key@2597af13-2ec2-42dd-8999-b26d61399fe5",
  "evidence": {
    "occurrences": [
      {
        "location": "src/main/java/lab/App.java",
        "line": 44,
        "offset": 31,
        "additionalContext": "java.security.KeyPairGenerator#getInstance(Ljava/lang/String;)Ljava/security/KeyPairGenerator;"
      }
    ]
  },
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "secret-key",
      "size": 2048
    }
  }
}
```

Its one dependency is the algorithm `RSA-2048`, with `primitive` `pke`. The name says `key`, and the type says `secret-key`.

It is the same for every algorithm I tried, in three scanned projects:

| Project | Entries at `KeyPairGenerator#getInstance` | Typed `secret-key` | Algorithms named in the code |
| --- | --- | --- | --- |
| An app of eight uses | 3 | 3 | RSA, EC |
| A probe of 55 cases | 19 | 19 | RSA, EC, DH, Ed25519, X25519, ML-KEM, ML-KEM-768, ML-DSA-65 (the JDK's, and BouncyCastle's as a provider) |
| The reproducer of #572 | 4 | 4 | ML-KEM, ML-KEM-768, ML-DSA, DH |

In the probe, 17 more entries are `secret-key`, and those are symmetric keys (`SecretKeySpec`, `KeyGenerator`, `SecretKeyFactory`, `Cipher`). So 36 entries have the same type, and 19 of them are key pairs. The type `public-key` appears once, at `KeyFactory#getInstance`, for a public key read back from its encoding. No entry of the three files is `private-key`.

### Where it seems to come from

Read at tag 1.7.0. The same logic is on `main` at 7755c8b; I did not scan with a build of `main`.

- `JcaKeyPairGeneratorGetInstance` builds its rules for a `KeyContext` of kind `NONE`.
- `JavaKeyContextTranslator.translateJCA` wraps the algorithm in a `Key`, and returns a `PrivateKey`, a `PublicKey` or a `SecretKey` only when the detection context is a `PrivateKeyContext`, a `PublicKeyContext` or a `SecretKeyContext`. For a `KeyContext` it returns the plain `Key`.
- `RelatedCryptoMaterialComponentBuilder.type` gives a `SecretKey` and a plain `Key` the same value: `type.is(SecretKey.class) || type.is(Key.class)` sets `RelatedCryptoMaterialType.SECRET_KEY`.

### Why it matters

CycloneDX 1.6 describes `secret-key` as a key of symmetric cryptography ("A key used to encrypt and decrypt messages in symmetric cryptography"). It has `private-key` and `public-key` for the two keys of a pair, and `key` for a key of no stated kind.

A consumer that sorts key material by `type` counts every RSA, EC, DH, ML-KEM and ML-DSA key pair of these projects as a symmetric key. For a post-quantum migration that is the wrong pile: the key pairs on RSA, EC and DH are the ones that have to move. In the example the algorithm the key depends on is right (`RSA-2048`, `pke`), so two fields of the same key disagree.

### What would help

Either of these removes the disagreement:

- `private-key`, or a `private-key` and a `public-key`, for what a key pair generator makes.
- `key`, the schema's value for a key of no stated kind, where the plugin has a plain `Key`.

If you prefer another mapping, tell me and I will scan again.

### Reproduce

The method above is `signingKey()` of the app (`App.java`, line 43). Cases S04, S05 and S06 of the reproducer pasted in #572 show it too: in the lab's copy of `Sizes.java` their entries are at lines 58, 66 and 78, and the fourth is at line 19 of `Inputs.java`.

The three CBOMs are in the lab, https://github.com/appseclab-io/notes/tree/main/001-099/013-what-a-cbom-reads-in-java: `cbom-sonar-app.json`, `cbom-sonar-probe.json` and `upstream/sonar-cryptography/cbom-sonar-repro.json`. This prints the types of the entries at a key pair generator:

```bash
jq -r '[.components[] | select(.cryptoProperties.assetType == "related-crypto-material") | select(any(.evidence.occurrences[]?; (.additionalContext // "") | test("KeyPairGenerator"))) | .cryptoProperties.relatedCryptoMaterialProperties.type] | group_by(.) | map("\(.[0]) \(length)") | join(", ")' cbom-sonar-probe.json
```

It answers `secret-key 19`, and `secret-key 3` and `secret-key 4` for the other two files.

The full test, with 55 cases read by this plugin and by cdxgen, is written up at https://www.appseclab.io/blog/013-what-a-cbom-reads-in-java/

### AI use

The test cases, the reading of the plugin's sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run and every scan quoted here was executed on my machine and server.
