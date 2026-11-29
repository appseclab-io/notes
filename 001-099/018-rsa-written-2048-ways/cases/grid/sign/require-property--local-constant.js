const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name in a constant inside the function.
function run({ privateKey, data }) {
  const algorithm = 'RSA-SHA256';
  return createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
