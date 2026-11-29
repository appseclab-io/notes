// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. ES module, await import inside the function. The name in a field of the class.
class Sealer {
  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  async run({ publicKey, secret }) {
    const { CompactEncrypt } = await import('jose');
    return new CompactEncrypt(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

export function run(...args) {
  return new Sealer().run(...args);
}
