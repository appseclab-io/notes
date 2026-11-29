// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
}
