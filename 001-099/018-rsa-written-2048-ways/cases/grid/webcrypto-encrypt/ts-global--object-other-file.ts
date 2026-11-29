import { RSA_OAEP } from './settings.mjs';

// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object from another file of the project.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
