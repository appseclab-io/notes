// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a parameter with a default value.
function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  return require('node:crypto').createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
