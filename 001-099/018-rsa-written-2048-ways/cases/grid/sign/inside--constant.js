// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
