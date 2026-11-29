const crypto = require('crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. require('crypto'), without the node: prefix. The name from an environment variable, with a default.
function run({ privateKey, data }) {
  return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
