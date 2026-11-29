const { subtle } = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the global. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

function run({ signingKey, data }) {
  return subtle.sign(CHOICES[0], signingKey, data);
}

module.exports = { run };
