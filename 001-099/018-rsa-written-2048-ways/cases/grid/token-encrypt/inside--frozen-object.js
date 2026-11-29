// Encrypt a token: RSA-OAEP-256 carries the content key, through jose. require inside the function. The name in a property of a frozen object.
const settings = Object.freeze({ keyAlgorithm: 'RSA-OAEP-256' });

function run({ publicKey, secret }) {
  const { CompactEncrypt } = require('jose');
  return new CompactEncrypt(secret).setProtectedHeader({ alg: settings.keyAlgorithm, enc: 'A256GCM' }).encrypt(publicKey);
}

module.exports = { run };
