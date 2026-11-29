// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

function run({ privateKey, data }) {
  return require('node:crypto').createSign(SIGNATURE).update(data).sign(privateKey);
}

module.exports = { run };
