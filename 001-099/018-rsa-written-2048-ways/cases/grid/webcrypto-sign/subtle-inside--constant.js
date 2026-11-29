// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
