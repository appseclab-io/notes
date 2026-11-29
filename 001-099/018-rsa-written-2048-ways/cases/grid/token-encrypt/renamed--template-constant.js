const { CompactEncrypt: TokenSealer } = require('jose');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The class taken under another name. The name in a template literal with a constant inside.
function run({ publicKey, secret }) {
  const bits = 256;
  return new TokenSealer(secret).setProtectedHeader({ alg: `RSA-OAEP-${bits}`, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
