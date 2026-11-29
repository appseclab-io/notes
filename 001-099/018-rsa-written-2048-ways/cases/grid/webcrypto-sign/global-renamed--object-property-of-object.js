const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  return webCrypto.subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
