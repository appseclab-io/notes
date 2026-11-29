// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
