const crypto = require('./lib/crypto.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module re-exported by a file of the project. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
