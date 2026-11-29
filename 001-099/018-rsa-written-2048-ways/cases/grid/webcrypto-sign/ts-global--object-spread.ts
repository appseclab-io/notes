// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}
