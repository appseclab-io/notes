const jose = require('jose');

const { CompactEncrypt } = jose;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken by name on a later line. The control: written in the call.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
