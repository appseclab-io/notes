const crypto = require('./lib/crypto.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module re-exported by a file of the project. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

function run({ privateKey, data }) {
  return crypto.createSign(ALLOWED[0]).update(data).sign(privateKey);
}

module.exports = { run };
