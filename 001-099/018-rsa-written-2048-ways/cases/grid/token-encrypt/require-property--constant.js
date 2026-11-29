const CompactEncrypt = require('jose').CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class as a property of the require call. The name in a constant of the file.
const KEY_ALGORITHM = 'RSA-OAEP-256';

function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: KEY_ALGORITHM, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
