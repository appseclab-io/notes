// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The name from an environment variable, with a default.
class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
