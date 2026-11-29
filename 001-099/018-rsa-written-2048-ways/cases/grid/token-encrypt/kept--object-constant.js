const jose = require('jose');

const TokenSealer = jose.CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class kept in a variable. The object in a constant of the file.
const HEADER = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader(HEADER).encrypt(publicKey);
}

module.exports = { run };
