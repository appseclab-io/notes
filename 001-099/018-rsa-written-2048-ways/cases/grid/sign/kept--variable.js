const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a variable set on another line.
function run({ privateKey, data }) {
  let algorithm;
  algorithm = 'RSA-SHA256';
  return makeSigner(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
