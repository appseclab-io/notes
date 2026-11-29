const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  return createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
