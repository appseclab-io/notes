const jose = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library under a name. The name as the first item of a list.
const ALLOWED = ['RSA-OAEP-256', 'RSA-OAEP'];

function run({ publicKey, secret }) {
  return new jose.CompactEncrypt(secret).setProtectedHeader({ alg: ALLOWED[0], enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
