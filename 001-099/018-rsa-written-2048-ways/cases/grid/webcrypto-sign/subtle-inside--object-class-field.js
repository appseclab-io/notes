// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    const { subtle } = crypto;
    return subtle.sign(this.algorithm, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
