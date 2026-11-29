const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name turned to lower case in the call.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}

module.exports = { run };
