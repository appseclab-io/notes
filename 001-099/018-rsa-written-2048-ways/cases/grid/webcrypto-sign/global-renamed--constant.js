const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  return webCrypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
