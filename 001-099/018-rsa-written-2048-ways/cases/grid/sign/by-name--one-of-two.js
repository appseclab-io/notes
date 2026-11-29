const { createSign } = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name from the module. One of two names, both RSA.
function run({ privateKey, data }, other) {
  return createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
