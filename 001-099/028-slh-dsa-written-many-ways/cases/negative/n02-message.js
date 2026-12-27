// Refuses a request that asks for the lowest category.
const MESSAGE = 'slh-dsa-sha2-128s keys are no longer accepted';

function run() {
  return new Error(MESSAGE).message;
}

module.exports = { run };
