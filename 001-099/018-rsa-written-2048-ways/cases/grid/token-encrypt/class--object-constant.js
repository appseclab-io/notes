const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. Inside a method of a class. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

class Sealer {
  run({ publicKey, secret }) {
    return new CompactEncrypt(secret).setProtectedHeader(HEADER).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
