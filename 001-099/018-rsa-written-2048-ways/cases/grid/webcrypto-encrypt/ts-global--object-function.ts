// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}
