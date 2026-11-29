const crypto = require('crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. require('crypto'), without the node: prefix. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
