const CompactEncrypt = require('jose').CompactEncrypt;
const settings = require('./settings.json');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class as a property of the require call. The name from a JSON file of the project.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
