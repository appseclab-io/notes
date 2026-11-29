const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return makeSigner(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
