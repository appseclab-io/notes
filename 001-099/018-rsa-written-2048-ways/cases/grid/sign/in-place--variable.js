// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a variable set on another line.
function run({ privateKey, data }) {
  let algorithm;
  algorithm = 'RSA-SHA256';
  return require('node:crypto').createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };
