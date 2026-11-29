// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign(CHOICES[0], signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
