// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object in a parameter with a default value.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }, algorithm = { name: 'RSA-OAEP' }) {
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
