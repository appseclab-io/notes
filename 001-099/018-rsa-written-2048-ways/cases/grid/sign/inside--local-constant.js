// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name in a constant inside the function.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  const algorithm = 'RSA-SHA256';
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
