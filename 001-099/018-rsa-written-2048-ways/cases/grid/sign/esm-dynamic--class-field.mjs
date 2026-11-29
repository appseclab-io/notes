// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The name in a field of the class.
class Signer {
  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  async run({ privateKey, data }) {
    const crypto = await import('node:crypto');
    return crypto.createSign(this.algorithm).update(data).sign(privateKey);
  }
}

export function run(...args) {
  return new Signer().run(...args);
}
