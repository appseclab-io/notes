const CompactEncrypt = require('jose').CompactEncrypt;

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class as a property of the require call. The control: written in the call.
function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
