const jose = require('jose');
const settings = require('./settings.json');

const TokenSealer = jose.CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class kept in a variable. The name from a JSON file of the project.
function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
