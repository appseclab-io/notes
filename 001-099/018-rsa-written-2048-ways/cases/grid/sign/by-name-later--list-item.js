const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

function run({ privateKey, data }) {
  return createSign(ALLOWED[0]).update(data).sign(privateKey);
}

module.exports = { run };
