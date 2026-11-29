// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The name in a property of an object of the file.
const settings = { signature: 'RSA-SHA256' };

function run({ privateKey, data }) {
  return require('node:crypto').createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };
