const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  return subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
