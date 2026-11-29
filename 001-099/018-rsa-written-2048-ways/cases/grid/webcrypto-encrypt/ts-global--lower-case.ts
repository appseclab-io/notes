// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The name in lower case.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
}
