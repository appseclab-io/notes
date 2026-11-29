// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The name in lower case.
class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
