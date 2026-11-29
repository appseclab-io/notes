// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object in a parameter with a default value.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return crypto.subtle.sign(algorithm, signingKey, data);
}
