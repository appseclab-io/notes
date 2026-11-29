const { CompactEncrypt } = require('jose');
const settings = require('./settings.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The control: the class taken by name from require('jose'). The name from another file of the project.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
