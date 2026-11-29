const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). One of two names, both RSA.
function run({ privateKey, data }, other) {
  return crypto.createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
