const createSign = require('node:crypto').createSign;
const settings = require('./settings.json');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
