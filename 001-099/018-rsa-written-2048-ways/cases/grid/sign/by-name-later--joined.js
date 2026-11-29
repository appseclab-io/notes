const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name as two strings joined with +.
function run({ privateKey, data }) {
  return createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}

module.exports = { run };
