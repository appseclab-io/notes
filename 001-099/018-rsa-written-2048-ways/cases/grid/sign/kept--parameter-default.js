const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a parameter with a default value.
function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  return makeSigner(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
