// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign(signingAlgorithm(), signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
