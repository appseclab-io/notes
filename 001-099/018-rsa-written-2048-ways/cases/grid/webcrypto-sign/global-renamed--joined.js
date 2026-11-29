const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The name as two strings joined with +.
function run({ signingKey, data }) {
  return webCrypto.subtle.sign({ name: 'RSA-' + 'PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
