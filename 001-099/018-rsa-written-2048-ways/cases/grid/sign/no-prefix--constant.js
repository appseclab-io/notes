const crypto = require('crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. require('crypto'), without the node: prefix. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
