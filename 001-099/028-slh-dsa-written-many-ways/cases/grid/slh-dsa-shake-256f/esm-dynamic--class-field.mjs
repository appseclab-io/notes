// Make an SLH-DSA key pair. ES module, await import inside the function. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-256f';
  }

  async run() {
    const crypto = await import('node:crypto');
    return crypto.generateKeyPairSync(this.type);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}
