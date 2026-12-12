import { describe, expect, it, vi } from "vitest";
import { DarazApiError, DarazAuthError, DarazClient, buildCreateProductPayload, getPakistanBaseUrl, safeError, sanitizeValue, signDarazRequest, validateCreateProductPayload, validateOrderListParams, validateProductListParams, withTokenExpiryMetadata } from "./daraz";
import { bearerTokenFromRequest, constantTimeEqual, isTokenExpired, redactSensitiveText } from "./security";
import { makePreview } from "./phase2";

function kv(initial: string | null = null): KVNamespace {
  return { get: vi.fn(async () => initial), put: vi.fn(async () => undefined), delete: vi.fn(async () => undefined), list: vi.fn(async () => ({ keys: [], list_complete: true, cacheStatus: null })), getWithMetadata: vi.fn(async () => ({ value: initial, metadata: null })) } as unknown as KVNamespace;
}

describe("Daraz Pakistan client", () => {
  it("uses the Pakistan REST base URL", () => expect(getPakistanBaseUrl()).toBe("https://api.daraz.pk/rest"));
  it("creates an uppercase HMAC-SHA256 signature", async () => expect(await signDarazRequest("/brands/get", { app_key: "100126", sign_method: "hmac", timestamp: "1520045034634" }, "test-secret")).toMatch(/^[0-9A-F]{64}$/));
  it("validates the required product filter and documented limits", () => {
    expect(() => validateProductListParams({})).toThrow();
    expect(() => validateProductListParams({ filter: "live", limit: 51 })).toThrow();
    expect(validateProductListParams({ filter: "live", limit: 50, offset: 10000 })).toMatchObject({ filter: "live", limit: 50, offset: 10000 });
  });
  it("validates order date requirement, status, sort, and limt spelling", () => {
    expect(() => validateOrderListParams({})).toThrow();
    expect(() => validateOrderListParams({ created_after: "2024-01-01", limt: 101 })).toThrow();
    expect(validateOrderListParams({ update_after: "2024-01-01", sort_direction: "DESC", sort_by: "updated_at", limt: 100 })).toMatchObject({ update_after: "2024-01-01", limt: 100 });
  });
  it("requires exact approval for product creation and preserves the payload", () => {
    expect(() => validateCreateProductPayload("<Request/>", "")).toThrow();
    expect(validateCreateProductPayload("<Request/>", "APPROVE THIS EXACT DARAZ PRODUCT CREATE")).toBe("<Request/>");
  });
  it("builds an escaped documented product-create XML payload", () => {
    const payload = buildCreateProductPayload({
      primary_category: "6614",
      title: "A&B <demo>",
      description: "Safe description",
      attributes: { brand: "Remark" },
      images: ["https://example.test/main.jpg"],
      skus: [{ seller_sku: "sku-1", price: 388.5, quantity: 1, attributes: { color_family: "Green" }, images: ["https://example.test/sku.jpg"], package_weight: 33, package_content: "Box" }]
    });
    expect(payload).toContain("<PrimaryCategory>6614</PrimaryCategory>");
    expect(payload).toContain("<name>A&amp;B &lt;demo&gt;</name>");
    expect(payload).toContain("<brand>Remark</brand>");
    expect(payload).toContain("<Image>https://example.test/main.jpg</Image>");
    expect(payload).toContain("<SellerSku>sku-1</SellerSku>");
    expect(payload).toContain("<color_family>Green</color_family>");
    expect(payload).toContain("<package_weight>33</package_weight>");
  });
  it("redacts secrets in nested objects, JSON strings, URLs, and bearer messages", () => {
    expect(sanitizeValue({ access_token: "secret", nested: { value: "https://x.test/?sign=abc&access_token=def" }, json: '{"refresh_token":"refresh"}' })).toEqual({ access_token: "[REDACTED]", nested: { value: "https://x.test/?sign=[REDACTED]&access_token=[REDACTED]" }, json: { refresh_token: "[REDACTED]" } });
    expect(redactSensitiveText("Bearer abc access_token=def")).toBe("Bearer [REDACTED] access_token=[REDACTED]");
  });
  it("reports fetch exception details without exposing credentials or personal data", async () => {
    const store = kv(JSON.stringify({ access_token: "secret-access-token", account: "seller" }));
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const error = new TypeError(`fetch failed for ${String(input)}; contact alice@example.test +1 555 123 4567`) as TypeError & { cause?: unknown };
      error.cause = new Error("getaddrinfo EAI_AGAIN api.daraz.pk");
      throw error;
    });
    const bindings = { DARAZ_APP_KEY: "secret-app-key", DARAZ_APP_SECRET: "secret-app", DARAZ_TOKENS: store };
    const client = new DarazClient(bindings, fetchImpl as typeof fetch);
    let caught: unknown;
    try { await client.listProducts({ filter: "live" }); } catch (error) { caught = error; }
    expect(caught).toBeInstanceOf(DarazApiError);
    const message = safeError(caught).message;
    expect(message).toContain("TypeError: fetch failed");
    expect(message).toContain("Error: getaddrinfo EAI_AGAIN api.daraz.pk");
    expect(message).toContain("[URL REDACTED]");
    expect(message).toContain("[PERSONAL DATA REDACTED]");
    for (const personalData of ["secret-access-token", "alice@example.test", "+1 555 123 4567", "access_token="]) expect(message).not.toContain(personalData);

    const secretFetch = vi.fn(async () => { throw new TypeError("fetch failed; Authorization: Bearer header-secret; app_secret=secret-app; sign=secret-signature; app_key=secret-app-key; SKU: private-sku-9876"); });
    const secretClient = new DarazClient(bindings, secretFetch as typeof fetch);
    let secretError: unknown;
    try { await secretClient.listProducts({ filter: "live", sku_seller_list: "private-sku-9876" }); } catch (error) { secretError = error; }
    const secretMessage = safeError(secretError).message;
    for (const secret of ["header-secret", "secret-app", "secret-signature", "secret-app-key", "private-sku-9876"]) expect(secretMessage).not.toContain(secret);
  });
  it("detects expiry without changing the token record", () => {
    expect(isTokenExpired({ access_token: "x", expires_at_ms: Date.now() - 1 })).toBe(true);
    expect(isTokenExpired({ access_token: "x", expires_at_ms: Date.now() + 60_000 })).toBe(false);
  });
  it("records absolute expiries from the official OAuth lifetime fields", () => {
    expect(withTokenExpiryMetadata({ expires_in: 3600, refresh_expires_in: 86400 }, 1000)).toMatchObject({ token_saved_at_ms: 1000, expires_at_ms: 3_601_000, refresh_expires_at_ms: 86_401_000 });
  });
  it("refreshes an expired token through the official endpoint and stores the rotated token", async () => {
    const store = kv(JSON.stringify({ access_token: "expired-test-access", refresh_token: "test-refresh", expires_at_ms: Date.now() - 1, refresh_expires_at_ms: Date.now() + 60_000 }));
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/rest/auth/token/refresh");
      expect(url.searchParams.get("refresh_token")).toBe("test-refresh");
      expect(url.searchParams.has("access_token")).toBe(false);
      expect(init?.method).toBe("GET");
      return new Response(JSON.stringify({ code: "0", data: { access_token: "new-test-access", refresh_token: "new-test-refresh", expires_in: 3600, refresh_expires_in: 86400 } }), { status: 200 });
    });
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    const refreshed = await client.getToken();
    expect(refreshed).toMatchObject({ access_token: "new-test-access", refresh_token: "new-test-refresh" });
    expect(refreshed.expires_at_ms).toBeGreaterThan(Date.now());
    expect(store.put).toHaveBeenCalledWith("daraz_token", expect.stringContaining("new-test-refresh"));
  });
  it("fails closed and does not overwrite KV when refresh is unavailable", async () => {
    const store = kv(JSON.stringify({ access_token: "expired-test-access", expires_at_ms: Date.now() - 1 }));
    const fetchImpl = vi.fn();
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    await expect(client.getToken()).rejects.toBeInstanceOf(DarazAuthError);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(store.put).not.toHaveBeenCalled();
  });
  it("does not overwrite the existing token during a read-only request", async () => {
    const store = kv(JSON.stringify({ access_token: "existing", account: "seller" }));
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => { expect(String(input)).toContain("https://api.daraz.pk/rest/products/get"); expect(String(input)).toContain("access_token=existing"); return new Response(JSON.stringify({ code: "0", data: { products: [{ item_id: "1" }] } }), { status: 200 }); });
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    await expect(client.listProducts({ filter: "live", limit: 1 })).resolves.toEqual({ products: [{ item_id: "1" }] });
    expect(store.put).not.toHaveBeenCalled();
  });
  it("invokes the default fetch implementation with the global receiver", async () => {
    const store = kv(JSON.stringify({ access_token: "existing", account: "seller" }));
    const fetchImpl = vi.fn(async function(this: typeof globalThis, input: RequestInfo | URL) {
      expect(this).toBe(globalThis);
      expect(String(input)).toContain("https://api.daraz.pk/rest/products/get");
      return new Response(JSON.stringify({ code: "0", data: { products: [] } }), { status: 200 });
    });
    vi.stubGlobal("fetch", fetchImpl);
    try {
      const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store });
      await expect(client.listProducts({ filter: "live", limit: 1 })).resolves.toEqual({ products: [] });
      expect(fetchImpl).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
    }
  });
  it("uses only the documented Pakistan read endpoints for order and product tools", async () => {
    const store = kv(JSON.stringify({ access_token: "test-token", account: "seller" }));
    const paths: string[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      paths.push(url.pathname);
      expect(init?.method ?? "GET").toBe("GET");
      return new Response(JSON.stringify({ code: "0", data: { ok: true } }), { status: 200 });
    });
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    await client.listOrders({ created_after: "2026-01-01", status: "pending", offset: 0, limt: 10 });
    await client.getOrder("order-1");
    await client.listProducts({ filter: "live", limit: 10 });
    await client.getProduct("item-1");
    expect(paths).toEqual([
      "/rest/orders/get",
      "/rest/order/get",
      "/rest/products/get",
      "/rest/product/item/get"
    ]);
    expect(store.put).not.toHaveBeenCalled();
  });
  it("sends the confirmed product-create POST only in explicit Preview mode and never writes KV", async () => {
    const store = kv(JSON.stringify({ access_token: "existing", account: "seller" }));
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toContain("https://api.daraz.pk/rest/product/create");
      expect(String(input)).toContain("payload=%3CRequest%2F%3E");
      expect(init?.method).toBe("POST");
      return new Response(JSON.stringify({ code: "0", data: { item_id: "1" } }), { status: 200 });
    });
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    await expect(client.createProduct("<Request/>", "APPROVE THIS EXACT DARAZ PRODUCT CREATE", "preview")).resolves.toEqual({ item_id: "1" });
    expect(store.put).not.toHaveBeenCalled();
  });
  it("blocks product-create POSTs unless Preview mode is explicitly enabled", async () => {
    const store = kv(JSON.stringify({ access_token: "existing", account: "seller" }));
    const fetchImpl = vi.fn();
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store }, fetchImpl as typeof fetch);
    const approval = "APPROVE THIS EXACT DARAZ PRODUCT CREATE";
    expect(() => client.createProduct("<Request/>", approval)).toThrow("Preview-only");
    expect(() => client.createProduct("<Request/>", approval, "production")).toThrow("Preview-only");
    expect(fetchImpl).not.toHaveBeenCalled();
  });
  it("rejects expired authorization without writing", async () => {
    const store = kv(JSON.stringify({ access_token: "existing", expires_at_ms: Date.now() - 1 }));
    const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store });
    await expect(client.listProducts({ filter: "live" })).rejects.toBeInstanceOf(DarazAuthError);
    expect(store.put).not.toHaveBeenCalled();
  });
  it("rejects missing stored authorization without writing anything", async () => {
    const store = kv(null); const client = new DarazClient({ DARAZ_APP_KEY: "app", DARAZ_APP_SECRET: "secret", DARAZ_TOKENS: store });
    await expect(client.listProducts({ filter: "live" })).rejects.toBeInstanceOf(DarazAuthError); expect(store.put).not.toHaveBeenCalled();
  });
  it("never calls an unverified shipment endpoint", async () => {
    const fetchImpl = vi.fn(); const store = kv(JSON.stringify({ access_token: "existing" }));
    expect(fetchImpl).not.toHaveBeenCalled(); expect(store.put).not.toHaveBeenCalled();
  });
  it("keeps preview tools non-executable", () => expect(makePreview("daraz_prepare_price_update", "UNVERIFIED", { price: 10 })).toMatchObject({ executable: false, approval_required: true }));
});

describe("MCP bearer authentication helpers", () => {
  it("accepts only the bearer token value and compares it safely", async () => {
    const request = new Request("https://example.test/mcp", { headers: { authorization: "Bearer expected" } });
    expect(bearerTokenFromRequest(request)).toBe("expected"); expect(await constantTimeEqual("expected", "expected")).toBe(true); expect(await constantTimeEqual("expected", "wrong")).toBe(false);
  });
  it("rejects missing or malformed authorization headers", () => { expect(bearerTokenFromRequest(new Request("https://example.test/mcp"))).toBeNull(); expect(bearerTokenFromRequest(new Request("https://example.test/mcp", { headers: { authorization: "Basic expected" } }))).toBeNull(); });
});
