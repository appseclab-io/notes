// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name as two strings joined with +.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}

module.exports = { run };
