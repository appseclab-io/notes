// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object in a parameter with a default value.
class Signer {
  run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
    return crypto.subtle.sign(algorithm, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
