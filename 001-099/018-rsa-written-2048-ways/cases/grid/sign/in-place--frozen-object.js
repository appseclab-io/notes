// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

function run({ privateKey, data }) {
  return require('node:crypto').createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
