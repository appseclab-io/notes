const jose = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library under a name. The name in a constant of the file.
const KEY_ALGORITHM = 'RSA-OAEP-256';

function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: KEY_ALGORITHM, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
