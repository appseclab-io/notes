// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
}
