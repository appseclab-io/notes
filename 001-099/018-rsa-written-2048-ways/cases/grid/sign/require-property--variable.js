const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name in a variable set on another line.
function run({ privateKey, data }) {
  let algorithm;
  algorithm = 'RSA-SHA256';
  return createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
