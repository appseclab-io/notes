const { createSign: signer } = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken under another name. The control: written in the call.
function run({ privateKey, data }) {
  return signer('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
