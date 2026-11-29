const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name in a property of an object of the file.
const settings = { signature: 'RSA-SHA256' };

function run({ privateKey, data }) {
  return createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
