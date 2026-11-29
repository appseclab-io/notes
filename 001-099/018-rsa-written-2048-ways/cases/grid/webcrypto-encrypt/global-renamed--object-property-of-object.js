const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
