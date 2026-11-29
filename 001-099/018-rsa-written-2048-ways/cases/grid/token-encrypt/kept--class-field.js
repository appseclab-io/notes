const jose = require('jose');

const TokenSealer = jose.CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class kept in a variable. The name in a field of the class.
class Sealer {
  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  run({ publicKey, secret }) {
    return new TokenSealer(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
