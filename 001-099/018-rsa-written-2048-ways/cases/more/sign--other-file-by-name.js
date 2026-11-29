const crypto = require('node:crypto');
const { signature } = require('./settings.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name from another file, taken by name.
function run({ privateKey, data }) {
  return crypto.createSign(signature).update(data).sign(privateKey);
}

module.exports = { run };
