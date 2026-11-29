// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
