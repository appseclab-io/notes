const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The control: written in the call.
function run({ privateKey, data }) {
  return makeSigner('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
