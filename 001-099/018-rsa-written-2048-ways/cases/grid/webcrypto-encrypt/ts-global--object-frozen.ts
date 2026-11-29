// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
}
