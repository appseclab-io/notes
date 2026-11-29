// Refuses a request that asks for the old signature.
const MESSAGE = 'RSA-SHA256 signatures are no longer accepted';

function run() {
  return new Error(MESSAGE).message;
}

module.exports = { run };
