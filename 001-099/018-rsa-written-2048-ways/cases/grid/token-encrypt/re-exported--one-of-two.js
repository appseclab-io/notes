const { CompactEncrypt } = require('./lib/jose.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library re-exported by a file of the project. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
