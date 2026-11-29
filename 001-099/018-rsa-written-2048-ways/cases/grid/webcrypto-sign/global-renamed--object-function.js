const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

function run({ signingKey, data }) {
  return webCrypto.subtle.sign(signingAlgorithm(), signingKey, data);
}

module.exports = { run };
