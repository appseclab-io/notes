const jose = require('jose');
const settings = require('./settings.json');

const { CompactEncrypt } = jose;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken by name on a later line. The name from a JSON file of the project.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
