// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}
