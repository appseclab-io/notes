const { CompactEncrypt } = require('./lib/jose.js');

// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. The library re-exported by a file of the project. The name in a property of a frozen object.
const settings = Object.freeze({ keyAlgorithm: 'RSA-OAEP-256' });

function run({ publicKey, secret }) {
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
