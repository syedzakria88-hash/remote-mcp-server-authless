import { isTokenExpired, redactSensitive, redactSensitiveText } from "./security";

export interface DarazTokenRecord {
  access_token?: string;
  account?: string;
  country?: string;
  expires_in?: number;
  expires_at?: string | number;
  expires_at_ms?: number;
  refresh_token?: string;
  [key: string]: unknown;
}

export interface DarazBindings { DARAZ_APP_KEY: string; DARAZ_APP_SECRET: string; DARAZ_TOKENS: KVNamespace; }
export interface DarazRequestOptions { path: string; params?: Record<string, string | number | undefined>; method?: "GET" | "POST"; signal?: AbortSignal; }
export interface SafeDarazError { name: "DarazApiError" | "DarazConnectionError" | "DarazAuthError"; message: string; status?: number; code?: string; requestId?: string; }
const MAX_ERROR_TEXT = 240;

function fetchDiagnostic(error: unknown, sensitiveValues: string[]): string {
  const details: string[] = [];
  let current: unknown = error;
  for (let depth = 0; depth < 2 && current !== undefined; depth += 1) {
    const errorValue = current instanceof Error ? current : null;
    const rawType = errorValue ? errorValue.name : typeof current === "string" ? "StringRejection" : "NonErrorRejection";
    const type = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(rawType) ? rawType : "Error";
    let message = errorValue ? errorValue.message : typeof current === "string" ? current : "Fetch rejected with a non-Error value";
    for (const value of sensitiveValues) if (value.length >= 8) message = message.split(value).join("[REDACTED]");
    message = redactSensitiveText(message)
      .replace(/\b(app_key)\s*[:=]\s*["']?[^&\s,"'}]+/gi, "$1=[REDACTED]")
      .replace(/\b(authorization|proxy-authorization)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, "$1=[REDACTED]")
      .replace(/\bhttps?:\/\/[^\s"'<>]+/gi, "[URL REDACTED]")
      .replace(/\b[\w.+-]+@[\w.-]+\.[A-Z]{2,}\b/gi, "[PERSONAL DATA REDACTED]")
      .replace(/(?:\+?\d[\d().\s-]{5,}\d)/g, "[PERSONAL DATA REDACTED]")
      .replace(/\s+/g, " ")
      .trim();
    details.push(`${type}: ${(message || "no message").slice(0, depth === 0 ? 140 : 60)}`);
    current = errorValue ? (errorValue as Error & { cause?: unknown }).cause : undefined;
  }
  return `Could not contact Daraz API (${details.join(" <- ")})`.slice(0, MAX_ERROR_TEXT);
}

export function sanitizeValue(value: unknown): unknown {
  const redacted = redactSensitive(value);
  return typeof redacted === "string" && redacted.length > MAX_ERROR_TEXT ? `${redacted.slice(0, MAX_ERROR_TEXT)}…` : redacted;
}

export function safeError(error: unknown): SafeDarazError {
  if (error instanceof DarazApiError) return { name: "DarazApiError", message: redactSensitiveText(error.message), status: error.status, code: error.code, requestId: error.requestId };
  if (error instanceof DarazAuthError) return { name: "DarazAuthError", message: redactSensitiveText(error.message) };
  if (error instanceof Error) return { name: "DarazConnectionError", message: redactSensitiveText(error.message).slice(0, MAX_ERROR_TEXT) };
  return { name: "DarazConnectionError", message: "Unknown Daraz connection error" };
}

export function getPakistanBaseUrl(): string { return "https://api.daraz.pk/rest"; }

export async function signDarazRequest(path: string, params: Record<string, string>, secret: string): Promise<string> {
  const canonical = Object.keys(params).sort().map((key) => `${key}${params[key]}`).join("");
  const cryptoKey = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(path + canonical));
  return Array.from(new Uint8Array(signature)).map((byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export class DarazApiError extends Error {
  constructor(message: string, public readonly status?: number, public readonly code?: string, public readonly requestId?: string) { super(message); this.name = "DarazApiError"; }
}
export class DarazAuthError extends Error { constructor(message: string) { super(message); this.name = "DarazAuthError"; } }

export function validateProductListParams(params: Record<string, unknown>): Record<string, string | number> {
  const filter = params.filter;
  const filters = ["all", "live", "inactive", "deleted", "image-missing", "pending", "rejected", "sold-out"];
  if (typeof filter !== "string" || !filters.includes(filter)) throw new DarazApiError("Product filter is required and invalid");
  const output: Record<string, string | number> = { filter };
  for (const name of ["update_before", "create_before", "create_after", "update_after", "options", "sku_seller_list"]) {
    if (params[name] !== undefined) {
      if (typeof params[name] !== "string") throw new DarazApiError(`Product parameter ${name} must be a string`);
      output[name] = params[name] as string;
    }
  }
  for (const name of ["limit", "offset"]) {
    if (params[name] !== undefined && (!Number.isInteger(params[name]) || (params[name] as number) < 0)) throw new DarazApiError(`Product parameter ${name} must be a non-negative integer`);
  }
  if (params.limit !== undefined && (params.limit as number) > 50) throw new DarazApiError("Product limit cannot exceed 50");
  if (params.offset !== undefined && (params.offset as number) > 10000) throw new DarazApiError("Product offset cannot exceed 10000");
  if (params.limit !== undefined) output.limit = params.limit as number;
  if (params.offset !== undefined) output.offset = params.offset as number;
  return output;
}

export function validateOrderListParams(params: Record<string, unknown>): Record<string, string | number> {
  const output: Record<string, string | number> = {};
  const strings = ["update_before", "update_after", "created_before", "created_after", "sort_direction", "sort_by", "status"];
  for (const name of strings) if (params[name] !== undefined) {
    if (typeof params[name] !== "string") throw new DarazApiError(`Order parameter ${name} must be a string`);
    output[name] = params[name] as string;
  }
  if (params.update_after === undefined && params.created_after === undefined) throw new DarazApiError("Order list requires update_after or created_after");
  if (params.sort_direction !== undefined && !["ASC", "DESC"].includes(params.sort_direction as string)) throw new DarazApiError("Invalid order sort_direction");
  if (params.sort_by !== undefined && !["created_at", "updated_at"].includes(params.sort_by as string)) throw new DarazApiError("Invalid order sort_by");
  const statuses = ["unpaid", "pending", "canceled", "ready_to_ship", "delivered", "returned", "shipped", "failed", "topack", "toship"];
  if (params.status !== undefined && !statuses.includes(params.status as string)) throw new DarazApiError("Invalid order status");
  if (params.offset !== undefined && (!Number.isInteger(params.offset) || (params.offset as number) < 0)) throw new DarazApiError("Invalid order offset");
  if (params.limt !== undefined && (!Number.isInteger(params.limt) || (params.limt as number) < 0 || (params.limt as number) > 100)) throw new DarazApiError("Invalid order limt");
  for (const name of ["offset", "limt"]) if (params[name] !== undefined) output[name] = params[name] as number;
  return output;
}

export function validateCreateProductPayload(payload: unknown, approval: unknown): string {
  if (approval !== "APPROVE THIS EXACT DARAZ PRODUCT CREATE") throw new DarazApiError("Explicit approval is required for this Daraz write");
  if (typeof payload !== "string" || payload.trim().length < 1 || payload.length > 100000) throw new DarazApiError("Product payload must be a non-empty string of at most 100000 characters");
  return payload;
}

export interface CreateProductSkuInput {
  seller_sku: string;
  price: number;
  quantity: number;
  attributes?: Record<string, string | number>;
  images?: string[];
  package_length?: number;
  package_height?: number;
  package_weight?: number;
  package_width?: number;
  package_content?: string;
}

export interface CreateProductInput {
  primary_category: string;
  title: string;
  description: string;
  attributes?: Record<string, string | number>;
  images?: string[];
  skus: CreateProductSkuInput[];
}

function xmlEscape(value: string | number): string {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

function xmlElement(name: string, value: string | number): string {
  return `<${name}>${xmlEscape(value)}</${name}>`;
}

function xmlRecord(record: Record<string, string | number> | undefined): string {
  return Object.entries(record ?? {}).map(([name, value]) => xmlElement(name, value)).join("");
}

function xmlImages(images: string[] | undefined): string {
  return images?.length ? `<Images>${images.map((image) => xmlElement("Image", image)).join("")}</Images>` : "";
}

export function buildCreateProductPayload(input: CreateProductInput): string {
  const products = input.skus.map((sku) => {
    const packageFields = ["package_length", "package_height", "package_weight", "package_width", "package_content"]
      .filter((name) => sku[name as keyof CreateProductSkuInput] !== undefined)
      .map((name) => xmlElement(name, sku[name as keyof CreateProductSkuInput] as string | number))
      .join("");
    return `<Sku>${xmlElement("SellerSku", sku.seller_sku)}${xmlRecord(sku.attributes)}${xmlElement("quantity", sku.quantity)}${xmlElement("price", sku.price)}${packageFields}${xmlImages(sku.images)}</Sku>`;
  }).join("");
  return `<?xml version="1.0" encoding="UTF-8"?><Request><Product>${xmlElement("PrimaryCategory", input.primary_category)}${xmlImages(input.images)}<Attributes>${xmlElement("name", input.title)}${xmlElement("short_description", input.description)}${xmlRecord(input.attributes)}</Attributes><Skus>${products}</Skus></Product></Request>`;
}

function parseJson(text: string): Record<string, unknown> { try { const parsed: unknown = JSON.parse(text); return parsed && typeof parsed === "object" ? parsed as Record<string, unknown> : {}; } catch { return {}; } }
function responseData(result: Record<string, unknown>): unknown { return result.data ?? result; }
function apiError(result: Record<string, unknown>, status: number): DarazApiError {
  const data = result.data && typeof result.data === "object" ? result.data as Record<string, unknown> : {};
  const code = result.code ?? data.code; const requestId = result.request_id ?? data.request_id; const message = result.message ?? result.msg ?? data.message ?? data.msg;
  return new DarazApiError(typeof message === "string" ? redactSensitiveText(message).slice(0, MAX_ERROR_TEXT) : "Daraz API request failed", status, typeof code === "string" || typeof code === "number" ? String(code) : undefined, typeof requestId === "string" ? requestId : undefined);
}

function durationSeconds(value: unknown): number | undefined {
  const seconds = typeof value === "number" ? value : typeof value === "string" && /^\d+$/.test(value) ? Number(value) : undefined;
  return seconds !== undefined && Number.isFinite(seconds) && seconds > 0 ? seconds : undefined;
}

function timestampMs(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value < 10_000_000_000 ? value * 1000 : value;
  if (typeof value !== "string") return undefined;
  if (/^\d+$/.test(value)) return timestampMs(Number(value));
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}

const defaultFetch: typeof fetch = (...args) => globalThis.fetch(...args);

export function withTokenExpiryMetadata(token: Record<string, unknown>, savedAtMs = Date.now()): Record<string, unknown> {
  const expiresIn = durationSeconds(token.expires_in);
  const refreshExpiresIn = durationSeconds(token.refresh_expires_in);
  return {
    ...token,
    token_saved_at_ms: savedAtMs,
    ...(!token.expires_at_ms && !token.expires_at && expiresIn ? { expires_at_ms: savedAtMs + expiresIn * 1000 } : {}),
    ...(!token.refresh_expires_at_ms && !token.refresh_expires_at && refreshExpiresIn ? { refresh_expires_at_ms: savedAtMs + refreshExpiresIn * 1000 } : {})
  };
}

export class DarazClient {
  constructor(private readonly bindings: DarazBindings, private readonly fetchImpl: typeof fetch = defaultFetch) {}
  async getToken(): Promise<DarazTokenRecord> {
    const saved = await this.bindings.DARAZ_TOKENS.get("daraz_token");
    if (!saved) throw new DarazAuthError("Daraz seller account is not authorized");
    try {
      const parsed: unknown = JSON.parse(saved);
      if (!parsed || typeof parsed !== "object" || typeof (parsed as DarazTokenRecord).access_token !== "string") throw new Error("invalid token record");
      const token = parsed as DarazTokenRecord;
      if (isTokenExpired(token)) return await this.refreshToken(token);
      return token;
    } catch (error) {
      if (error instanceof DarazAuthError) throw error;
      throw new DarazAuthError("Stored Daraz authorization is invalid or could not be refreshed");
    }
  }
  private async refreshToken(current: DarazTokenRecord): Promise<DarazTokenRecord> {
    const refreshToken = typeof current.refresh_token === "string" ? current.refresh_token : "";
    const refreshExpiry = timestampMs(current.refresh_expires_at_ms ?? current.refresh_expires_at);
    if (!refreshToken || (refreshExpiry !== undefined && refreshExpiry <= Date.now()) || current.refresh_expires_in === 0 || current.refresh_expires_in === "0") {
      throw new DarazAuthError("Stored Daraz authorization has expired; reauthorization is required");
    }
    const appKey = this.bindings.DARAZ_APP_KEY?.trim();
    const secret = this.bindings.DARAZ_APP_SECRET?.trim();
    if (!appKey || !secret) throw new DarazAuthError("Daraz application credentials are not configured");
    const path = "/auth/token/refresh";
    const params: Record<string, string> = { app_key: appKey, refresh_token: refreshToken, sign_method: "hmac", timestamp: Date.now().toString() };
    params.sign = await signDarazRequest(path, params, secret);
    const url = new URL(`${getPakistanBaseUrl()}${path}`);
    for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
    let response: Response;
    try { response = await this.fetchImpl(url.toString(), { method: "GET" }); }
    catch { throw new DarazAuthError("Could not contact Daraz token refresh service"); }
    const result = parseJson(await response.text());
    if (!response.ok || (result.code !== undefined && String(result.code) !== "0")) throw apiError(result, response.status);
    const data = responseData(result);
    if (!data || typeof data !== "object") throw new DarazAuthError("Daraz token refresh returned invalid data");
    const next = withTokenExpiryMetadata(data as Record<string, unknown>);
    if (typeof next.access_token !== "string" || typeof next.refresh_token !== "string" || !durationSeconds(next.expires_in) || !durationSeconds(next.refresh_expires_in)) {
      throw new DarazAuthError("Daraz token refresh returned incomplete token data");
    }
    await this.bindings.DARAZ_TOKENS.put("daraz_token", JSON.stringify(next));
    return next as DarazTokenRecord;
  }
  async request(options: DarazRequestOptions): Promise<unknown> {
    const token = await this.getToken(); const appKey = this.bindings.DARAZ_APP_KEY?.trim(); const secret = this.bindings.DARAZ_APP_SECRET?.trim();
    if (!appKey || !secret) throw new DarazAuthError("Daraz application credentials are not configured");
    const params: Record<string, string> = { ...(Object.fromEntries(Object.entries(options.params ?? {}).filter(([, value]) => value !== undefined).map(([key, value]) => [key, String(value)]))), access_token: token.access_token as string, app_key: appKey, sign_method: "hmac", timestamp: Date.now().toString() };
    params.sign = await signDarazRequest(options.path, params, secret);
    const url = new URL(`${getPakistanBaseUrl()}${options.path}`); for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
    let response: Response; try { response = await this.fetchImpl(url.toString(), { method: options.method ?? "GET", signal: options.signal }); } catch (error) { throw new DarazApiError(fetchDiagnostic(error, Object.values(params))); }
    const result = parseJson(await response.text()); if (!response.ok || (result.code !== undefined && String(result.code) !== "0")) throw apiError(result, response.status);
    return sanitizeValue(responseData(result));
  }
  listProducts(params: Record<string, unknown> = {}) { return this.request({ path: "/products/get", params: validateProductListParams(params) }); }
  getProduct(itemId: string, sellerSku?: string) { return this.request({ path: "/product/item/get", params: { item_id: itemId, seller_sku: sellerSku } }); }
  getCategories(params: Record<string, string | number | undefined> = {}) { return this.request({ path: "/category/tree/get", params }); }
  getAttributes(categoryId: string) { return this.request({ path: "/category/attributes/get", params: { primary_category_id: categoryId } }); }
  listOrders(params: Record<string, unknown> = {}) { return this.request({ path: "/orders/get", params: validateOrderListParams(params) }); }
  getOrder(orderId: string) { return this.request({ path: "/order/get", params: { order_id: orderId } }); }
  createProduct(payload: string, approval: string, writeMode?: string) {
    const validatedPayload = validateCreateProductPayload(payload, approval);
    if (writeMode?.trim().toLowerCase() !== "preview") throw new DarazApiError("Product creation is blocked unless the explicit Preview-only DARAZ_WRITE_MODE=preview setting is enabled");
    return this.request({ path: "/product/create", method: "POST", params: { payload: validatedPayload } });
  }
}
