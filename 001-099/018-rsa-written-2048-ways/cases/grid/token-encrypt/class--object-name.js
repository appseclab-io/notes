const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. Inside a method of a class. The object under a name, inside the function.
class Sealer {
  run({ publicKey, secret }) {
    const header = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };
    return new CompactEncrypt(secret).setProtectedHeader(header).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
