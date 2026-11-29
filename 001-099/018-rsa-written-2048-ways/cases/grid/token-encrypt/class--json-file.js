const { CompactEncrypt } = require('jose');
const settings = require('./settings.json');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. Inside a method of a class. The name from a JSON file of the project.
class Sealer {
  run({ publicKey, secret }) {
    return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
  }
}

module.exports = { run: (...args) => new Sealer().run(...args) };
