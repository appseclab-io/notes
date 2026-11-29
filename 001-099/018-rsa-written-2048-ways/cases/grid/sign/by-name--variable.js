const { createSign } = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name from the module. The name in a variable set on another line.
function run({ privateKey, data }) {
  let algorithm;
  algorithm = 'RSA-SHA256';
  return createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
