const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The spelling of the standards.
function run({ privateKey, data }) {
  return crypto.createSign('sha256WithRSAEncryption').update(data).sign(privateKey);
}

module.exports = { run };
