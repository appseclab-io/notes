// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The name from an environment variable, with a default.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}
