// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name turned to lower case in the call.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  return crypto.createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}

module.exports = { run };
