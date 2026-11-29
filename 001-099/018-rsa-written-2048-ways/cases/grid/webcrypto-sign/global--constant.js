// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  return crypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
