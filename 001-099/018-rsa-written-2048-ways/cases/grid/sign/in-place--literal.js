// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The control: written in the call.
function run({ privateKey, data }) {
  return require('node:crypto').createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
