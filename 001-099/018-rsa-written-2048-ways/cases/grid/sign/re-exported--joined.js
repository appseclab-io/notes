const crypto = require('./lib/crypto.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module re-exported by a file of the project. The name as two strings joined with +.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}

module.exports = { run };
