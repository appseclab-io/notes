// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The name as two strings joined with +.
class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
