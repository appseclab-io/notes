// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-128f';
  }

  run() {
    return require('node:crypto').generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };
