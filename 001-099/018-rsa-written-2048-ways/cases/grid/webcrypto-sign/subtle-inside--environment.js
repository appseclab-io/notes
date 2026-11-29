// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The name from an environment variable, with a default.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ name: process.env.SIGN_ALGORITHM || 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
