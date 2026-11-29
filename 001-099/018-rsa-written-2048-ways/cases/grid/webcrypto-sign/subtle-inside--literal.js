// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The control: written in the call.
function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
