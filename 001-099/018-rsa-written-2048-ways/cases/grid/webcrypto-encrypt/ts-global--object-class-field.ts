// Encrypt with RSA through WebCrypto: RSA-OAEP. TypeScript, the global, with types. The object in a field of the class.
class Vault {
  algorithm: RsaOaepParams;

  constructor() {
    this.algorithm = { name: 'RSA-OAEP' };
  }

  run({ encryptionKey, secret }: { encryptionKey: CryptoKey; secret: BufferSource }) {
    return crypto.subtle.encrypt(this.algorithm, encryptionKey, secret);
  }
}

export function run(...args: unknown[]) {
  return new Vault().run(...args);
}
