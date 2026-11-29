// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  const bits = 256;
  return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
