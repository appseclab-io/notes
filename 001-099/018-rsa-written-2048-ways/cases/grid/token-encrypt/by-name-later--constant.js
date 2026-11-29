const jose = require('jose');

const { CompactEncrypt } = jose;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken by name on a later line. The name in a constant of the file.
const KEY_ALGORITHM = 'RSA-OAEP-256';

function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: KEY_ALGORITHM, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
