const crypto = require('crypto');
const settings = require('./settings.json');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. require('crypto'), without the node: prefix. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
