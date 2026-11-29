// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object in a constant of the file.
const RSA_PSS = { name: 'RSA-PSS', saltLength: 32 };

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign(RSA_PSS, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
