// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a field of the class.
class Sealer {
  constructor() {
    this.algorithm = 'RSA-OAEP-256';
  }

  run({ publicKey, secret }) {
    const { CompactEncrypt } = require('jose');
    return new CompactEncrypt(secret).setProtectedHeader({ alg: this.algorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
