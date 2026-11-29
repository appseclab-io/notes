// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
