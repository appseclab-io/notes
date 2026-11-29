// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. One of two names, both RSA.
function run({ privateKey, data }, other) {
  return require('node:crypto').createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
