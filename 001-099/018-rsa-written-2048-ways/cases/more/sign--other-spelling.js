const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). Another spelling the runtime accepts.
function run({ privateKey, data }) {
  return crypto.createSign('rsa-sha256').update(data).sign(privateKey);
}

module.exports = { run };
