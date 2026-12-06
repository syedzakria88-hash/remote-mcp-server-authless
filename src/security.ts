const SECRET_NAMES = /access[_-]?token|refresh[_-]?token|app[_-]?secret|mcp[_-]?auth[_-]?token|authorization[_-]?code|signature|(?:^|[_-])sign(?:ature)?$/i;

export function redactSensitiveText(input: string): string {
  let output = input;
  output = output.replace(/(Bearer\s+)[^\s,;"']+/gi, "$1[REDACTED]");
  output = output.replace(/([?&\s](?:access_token|refresh_token|app_secret|mcp_auth_token|authorization_code|sign|signature|code)=)[^&\s"']+/gi, "$1[REDACTED]");
  output = output.replace(/(\b(?:access_token|refresh_token|app_secret|mcp_auth_token|authorization_code|sign|signature)\b\s*[:=]\s*["']?)[^&\s,"'}]+/gi, "$1[REDACTED]");
  return output;
}

export function redactSensitive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactSensitive);
  if (value && typeof value === "object") {
    const output: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      output[key] = SECRET_NAMES.test(key) ? "[REDACTED]" : redactSensitive(item);
    }
    return output;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
      try { return redactSensitive(JSON.parse(trimmed)); } catch { /* redact as text below */ }
    }
    return redactSensitiveText(value);
  }
  return value;
}

export async function constantTimeEqual(left: string, right: string): Promise<boolean> {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  const length = Math.max(a.length, b.length);
  let difference = a.length ^ b.length;
  for (let index = 0; index < length; index += 1) difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  return difference === 0;
}

export function bearerTokenFromRequest(request: Request): string | null {
  const match = /^Bearer\s+(.+)$/i.exec(request.headers.get("authorization") ?? "");
  return match?.[1]?.trim() || null;
}

export function isTokenExpired(token: Record<string, unknown>, nowMs = Date.now()): boolean {
  const raw = token.expires_at_ms ?? token.expires_at ?? token.expiry;
  if (raw === undefined || raw === null) return false;
  if (typeof raw === "string" && Number.isNaN(Date.parse(raw))) return false;
  const parsed = typeof raw === "number" ? raw : typeof raw === "string" && /^\d+$/.test(raw) ? Number(raw) : Date.parse(String(raw));
  const expiryMs = parsed < 10_000_000_000 ? parsed * 1000 : parsed;
  return Number.isFinite(expiryMs) && expiryMs <= nowMs;
}
