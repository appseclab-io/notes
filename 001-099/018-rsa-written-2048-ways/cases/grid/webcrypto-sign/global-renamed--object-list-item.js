const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return webCrypto.subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
