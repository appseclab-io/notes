// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return require('node:crypto').createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };
