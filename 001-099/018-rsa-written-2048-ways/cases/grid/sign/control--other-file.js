const crypto = require('node:crypto');
const settings = require('./settings.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name from another file of the project.
function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
