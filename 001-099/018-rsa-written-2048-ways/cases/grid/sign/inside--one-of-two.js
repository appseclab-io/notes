// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. One of two names, both RSA.
function run({ privateKey, data }, other) {
  const crypto = require('node:crypto');
  return crypto.createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
