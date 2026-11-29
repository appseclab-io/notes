const jose = require('jose');

const TokenSealer = jose.CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class kept in a variable. The name in a property of a frozen object.
const settings = Object.freeze({ keyAlgorithm: 'RSA-OAEP-256' });

function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
