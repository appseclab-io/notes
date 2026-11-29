// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object in a constant of the file.
const RSA_PSS = { name: 'RSA-PSS', saltLength: 32 };

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}
