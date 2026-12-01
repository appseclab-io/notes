let pending;

function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  return pending;
}

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function sendAll(messages) {
  const key = await lazyKey();
  for (const message of messages) {
    await seal(key, message);
  }
}

export async function main(messages) {
  await sendAll(messages);
}
