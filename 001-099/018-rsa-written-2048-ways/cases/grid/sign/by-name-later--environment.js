const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name from an environment variable, with a default.
function run({ privateKey, data }) {
  return createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
