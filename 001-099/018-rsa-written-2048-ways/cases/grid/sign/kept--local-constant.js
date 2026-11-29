const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a constant inside the function.
function run({ privateKey, data }) {
  const algorithm = 'RSA-SHA256';
  return makeSigner(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
