const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

function run({ privateKey, data }) {
  return makeSigner(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
