const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  return createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
