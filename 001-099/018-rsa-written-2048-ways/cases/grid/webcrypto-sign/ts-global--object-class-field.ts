// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object in a field of the class.
class Signer {
  algorithm: RsaPssParams;

  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
    return crypto.subtle.sign(this.algorithm, signingKey, data);
  }
}

export function run(...args: unknown[]) {
  return new Signer().run(...args);
}
