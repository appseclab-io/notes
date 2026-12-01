const moduleKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

let current;

async function setUp() {
  current = moduleKey;
}

async function send(message) {
  return seal(current, message);
}

export async function main(messages) {
  await setUp();
  for (const message of messages) {
    await send(message);
  }
}
