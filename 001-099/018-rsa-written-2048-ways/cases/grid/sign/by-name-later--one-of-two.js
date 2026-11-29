const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. One of two names, both RSA.
function run({ privateKey, data }, other) {
  return createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
