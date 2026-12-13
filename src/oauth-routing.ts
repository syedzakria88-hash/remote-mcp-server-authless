async function hmac(message: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(message)
  );
  return Array.from(new Uint8Array(signature))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  const x = new TextEncoder().encode(a);
  const y = new TextEncoder().encode(b);
  let difference = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    difference |= (x[i] ?? 0) ^ (y[i] ?? 0);
  }
  return difference === 0;
}

export async function createPreviewState(
  secret: string,
  nonce = crypto.randomUUID()
): Promise<string> {
  if (!secret.trim()) throw new Error("OAuth routing secret is missing");
  const signature = await hmac(`preview-state:${nonce}`, secret);
  return `preview.${nonce}.${signature}`;
}

export async function verifyPreviewState(
  state: string,
  secret: string
): Promise<boolean> {
  if (!secret.trim()) return false;
  const parts = state.split(".");
  if (
    parts.length !== 3 ||
    parts[0] !== "preview" ||
    !/^[0-9a-f-]{36}$/i.test(parts[1]) ||
    !/^[0-9a-f]{64}$/i.test(parts[2])
  ) return false;

  const expected = await hmac(`preview-state:${parts[1]}`, secret);
  return constantTimeEqual(expected, parts[2]);
}

export async function signRelayRequest(
  code: string,
  state: string,
  timestamp: string,
  secret: string
): Promise<string> {
  if (!secret.trim()) throw new Error("OAuth routing secret is missing");
  return hmac(`${timestamp}\n${state}\n${code}`, secret);
}

export async function verifyRelayRequest(
  code: string,
  state: string,
  timestamp: string,
  signature: string,
  secret: string,
  now = Date.now()
): Promise<boolean> {
  if (!secret.trim() || !/^\d+$/.test(timestamp)) return false;
  const time = Number(timestamp);
  if (!Number.isSafeInteger(time) || Math.abs(now - time) > 300_000) return false;
  if (!/^[0-9a-f]{64}$/i.test(signature)) return false;

  const expected = await signRelayRequest(code, state, timestamp, secret);
  return constantTimeEqual(expected, signature);
}
