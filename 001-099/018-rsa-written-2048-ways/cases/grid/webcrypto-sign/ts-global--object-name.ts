// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object under a name, inside the function.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return crypto.subtle.sign(algorithm, signingKey, data);
}
