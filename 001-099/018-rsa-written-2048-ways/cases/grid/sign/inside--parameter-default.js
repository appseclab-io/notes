// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name in a parameter with a default value.
function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  const crypto = require('node:crypto');
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
