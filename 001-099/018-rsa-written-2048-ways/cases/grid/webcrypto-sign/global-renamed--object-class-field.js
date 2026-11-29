const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    return webCrypto.subtle.sign(this.algorithm, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
