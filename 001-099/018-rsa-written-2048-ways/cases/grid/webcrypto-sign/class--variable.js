// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The name in a variable set on another line.
class Signer {
  run({ signingKey, data }) {
    let name;
    name = 'RSA-PSS';
    return crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };
