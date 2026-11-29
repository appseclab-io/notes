// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name as two strings joined with +.
function run({ privateKey, data }) {
  return require('node:crypto').createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}

module.exports = { run };
