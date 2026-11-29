const { CompactEncrypt: TokenSealer } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken under another name. One of two names, both RSA.
function run({ publicKey, secret }, other) {
  return new TokenSealer(secret).setProtectedHeader({ alg: other ? 'RSA-OAEP' : 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
