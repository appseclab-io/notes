// Encrypt with RSA: OAEP and SHA-256. ES module, await import inside the function. The name in a field of the class.
class Vault {
  constructor() {
    this.hash = 'sha256';
  }

  async run({ publicKey, secret }) {
    const crypto = await import('node:crypto');
    return crypto.publicEncrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

export function run(...args) {
  return new Vault().run(...args);
}
