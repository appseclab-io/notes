// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object under a name, inside the function.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  const algorithm = { name: 'RSA-OAEP' };
  return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}
