// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
}
