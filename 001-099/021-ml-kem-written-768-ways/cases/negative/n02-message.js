// Refuses a request that asks for the lowest level.
const MESSAGE = 'ml-kem-512 keys are no longer accepted';

function run() {
  return new Error(MESSAGE).message;
}

module.exports = { run };
