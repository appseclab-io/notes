// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}
