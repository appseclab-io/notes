// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign(settings.signing, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
