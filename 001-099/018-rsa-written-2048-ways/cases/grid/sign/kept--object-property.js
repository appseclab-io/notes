const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a property of an object of the file.
const settings = { signature: 'RSA-SHA256' };

function run({ privateKey, data }) {
  return makeSigner(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
