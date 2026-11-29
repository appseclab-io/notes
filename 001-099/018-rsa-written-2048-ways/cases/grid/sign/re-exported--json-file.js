const crypto = require('./lib/crypto.js');
const settings = require('./settings.json');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module re-exported by a file of the project. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
