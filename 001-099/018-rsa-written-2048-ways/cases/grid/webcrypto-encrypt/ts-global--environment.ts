// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The name from an environment variable, with a default.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}
