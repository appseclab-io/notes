// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name from an environment variable, with a default.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
