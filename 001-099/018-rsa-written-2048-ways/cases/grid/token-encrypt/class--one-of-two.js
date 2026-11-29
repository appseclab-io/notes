const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. Inside a method of a class. One of two names, both RSA.
class Sealer {
  run({ publicKey, secret }, other) {
    return new CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
