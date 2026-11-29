// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The name in a variable set on another line.
export function run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
  let name;
  name = 'RSA-OAEP';
  return crypto.subtle.encrypt({ name: name }, encryptionKey, secret);
}
