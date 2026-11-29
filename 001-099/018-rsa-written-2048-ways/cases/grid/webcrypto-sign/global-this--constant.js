// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
