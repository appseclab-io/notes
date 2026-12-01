let current;
let uses = 0;

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function send(message) {
  if (uses % 4 === 0) {
    current = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  uses += 1;
  return seal(current, message);
}

export async function main(messages) {
  for (const message of messages) {
    await send(message);
  }
}
