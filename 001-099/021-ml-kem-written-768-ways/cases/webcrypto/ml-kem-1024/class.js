// Make an ML-KEM key pair through WebCrypto. Inside a method of a class. The control: the name written in the call.
class KeyMaker {
  run() {
    return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };
