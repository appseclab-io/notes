// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

function run({ privateKey, data }) {
  return require('node:crypto').createSign(ALLOWED[0]).update(data).sign(privateKey);
}

module.exports = { run };
