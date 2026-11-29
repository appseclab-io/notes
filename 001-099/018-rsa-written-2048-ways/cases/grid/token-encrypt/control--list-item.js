const { CompactEncrypt } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The control: the class taken by name from require('jose'). The name as the first item of a list.
const ALLOWED = ['RSA-OAEP-256', 'RSA-OAEP'];

function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: ALLOWED[0], enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
