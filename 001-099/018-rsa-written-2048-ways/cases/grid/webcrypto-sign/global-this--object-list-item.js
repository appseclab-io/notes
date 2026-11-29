// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
