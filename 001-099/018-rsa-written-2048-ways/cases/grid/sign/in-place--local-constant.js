// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a constant inside the function.
function run({ privateKey, data }) {
  const algorithm = 'RSA-SHA256';
  return require('node:crypto').createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
