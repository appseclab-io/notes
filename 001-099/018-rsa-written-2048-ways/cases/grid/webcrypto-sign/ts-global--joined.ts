// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The name as two strings joined with +.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}
