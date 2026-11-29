const jose = require('jose');

const { CompactEncrypt } = jose;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken by name on a later line. The name from an environment variable, with a default.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: process.env.KEY_ALGORITHM || 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
