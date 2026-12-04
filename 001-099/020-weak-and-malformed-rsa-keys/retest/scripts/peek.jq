def p($n): ([.properties[]? | select(.name==$n) | .value] | first);
(.components | map({key: .["bom-ref"], value: .}) | from_entries) as $by
| .components[] | select(.cryptoProperties.assetType=="certificate")
| select(.cryptoProperties.certificateProperties.subjectName | test($who))
| . as $c
| ($c.cryptoProperties.certificateProperties.relatedCryptographicAssets // [] | map(select(.type=="publicKey") | .ref) | first) as $kref
| ($by[$kref] // {}) as $k
| {subj: ($c.cryptoProperties.certificateProperties.subjectName | sub("CN=lab 020 ";"")),
   issues: $c | p("cdx:crypto:parseIssues"), alg: $c | p("cdx:crypto:algorithm"), strength: $c | p("cdx:crypto:keyStrength"),
   oid: $c | p("cdx:crypto:publicKeyAlgorithmOid"), sig: $c | p("cdx:crypto:signatureAlgorithm"),
   key: $k.name, size: $k.cryptoProperties.relatedCryptoMaterialProperties.size, fmt: $k.cryptoProperties.relatedCryptoMaterialProperties.format,
   kissues: $k | p("cdx:crypto:parseIssues"), kref: ($kref // "" | .[0:44]),
   kprops: [$k.properties[]? | select(.name | test("SrcFile|fingerprint|spkiSha256") | not) | "\(.name | sub("cdx:crypto:";""))=\(.value)"] | join(" ")}
| tostring
