const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The name turned to lower case in the call.
function run({ privateKey, data }) {
  return createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}

module.exports = { run };
