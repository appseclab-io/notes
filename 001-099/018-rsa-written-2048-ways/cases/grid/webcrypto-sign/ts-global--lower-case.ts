// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The name in lower case.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}
