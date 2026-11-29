const crypto = require('node:crypto');
const settings = require('./settings.json');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return makeSigner(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
