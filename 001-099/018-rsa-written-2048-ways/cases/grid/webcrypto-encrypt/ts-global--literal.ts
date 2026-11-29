// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The control: written in the call.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}
