const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

function run({ privateKey, data }) {
  return makeSigner(ALLOWED[0]).update(data).sign(privateKey);
}

module.exports = { run };
