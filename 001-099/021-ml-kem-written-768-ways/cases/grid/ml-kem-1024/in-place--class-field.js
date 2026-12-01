// Make an ML-KEM key pair. No name for the module: the require call used in place. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    return require('node:crypto').generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };
