const settings = require('./settings.json');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. require inside the function. The name from a JSON file of the project.
function run({ privateKey, data }) {
  const crypto = require('node:crypto');
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
