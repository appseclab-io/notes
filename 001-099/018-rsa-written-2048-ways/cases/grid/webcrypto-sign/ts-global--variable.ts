// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The name in a variable set on another line.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  let name;
  name = 'RSA-PSS';
  return crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}
