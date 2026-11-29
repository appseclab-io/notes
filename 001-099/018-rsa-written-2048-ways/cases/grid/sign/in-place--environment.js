// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name from an environment variable, with a default.
function run({ privateKey, data }) {
  return require('node:crypto').createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
