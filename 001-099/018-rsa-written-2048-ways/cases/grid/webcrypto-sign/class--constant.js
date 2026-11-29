// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
