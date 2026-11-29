const { CompactEncrypt: TokenSealer } = require('jose');
const settings = require('./settings.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken under another name. The name from another file of the project.
function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
