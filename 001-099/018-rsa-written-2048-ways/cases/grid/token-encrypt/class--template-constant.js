const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. Inside a method of a class. The name in a template literal with a constant inside.
class Sealer {
  run({ publicKey, secret }) {
    const bits = 256;
    return new CompactEncrypt(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
