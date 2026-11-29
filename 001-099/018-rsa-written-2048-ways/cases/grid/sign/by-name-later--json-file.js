const crypto = require('node:crypto');
const settings = require('./settings.json');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
