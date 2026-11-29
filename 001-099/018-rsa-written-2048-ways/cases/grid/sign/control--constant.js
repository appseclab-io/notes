const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
