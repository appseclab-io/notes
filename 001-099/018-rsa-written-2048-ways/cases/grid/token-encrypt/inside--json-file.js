const settings = require('./settings.json');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name from a JSON file of the project.
function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
