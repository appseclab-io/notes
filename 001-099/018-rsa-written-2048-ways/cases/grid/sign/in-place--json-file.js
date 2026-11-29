const settings = require('./settings.json');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name from a JSON file of the project.
function run({ privateKey, data }) {
  return require('node:crypto').createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
