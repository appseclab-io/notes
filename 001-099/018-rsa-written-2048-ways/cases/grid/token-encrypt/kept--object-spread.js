const jose = require('jose');

const TokenSealer = jose.CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class kept in a variable. The object spread from a base.
const BASE = { alg: 'RSA-OAEP-256', enc: 'A256GCM' };

function run({ publicKey, secret }) {
  return new TokenSealer(secret).setProtectedHeader({ ...BASE }).encrypt(publicKey);
}

module.exports = { run };
