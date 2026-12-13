import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { env } from "cloudflare:workers";
import { z } from "zod";
import {
  DarazClient,
  DarazBindings,
  safeError,
  signDarazRequest,
  withTokenExpiryMetadata,
  buildCreateProductPayload,
  CreateProductInput
} from "./daraz";
import { makePreview, phase2Tools } from "./phase2";
import { bearerTokenFromRequest, constantTimeEqual } from "./security";
import { createPreviewState, verifyPreviewState, signRelayRequest, verifyRelayRequest } from "./oauth-routing";

interface WorkerBindings extends DarazBindings {
  MCP_AUTH_TOKEN?: string;
  DARAZ_WRITE_MODE?: string;
  DARAZ_OAUTH_CALLBACK_URL?: string;
  DARAZ_OAUTH_ROUTING_SECRET?: string;
  DARAZ_OAUTH_ROUTING_MODE?: string;
  DARAZ_PREVIEW_RELAY_URL?: string;
}

const bindings = env as unknown as WorkerBindings;
const CALLBACK_URL = bindings.DARAZ_OAUTH_CALLBACK_URL?.trim() ?? "";
function textResult(value: unknown) {
  return { content: [{ type: "text" as const, text: JSON.stringify(value, null, 2) }] };
}

function errorResult(error: unknown) {
  const safe = safeError(error);
  return {
    isError: true,
    content: [{ type: "text" as const, text: JSON.stringify({ error: safe }, null, 2) }]
  };
}

function idSchema(name: string) {
  return z.object({ [name]: z.string().trim().min(1).max(128) });
}

async function isAuthorized(request: Request): Promise<boolean> {
  const configured = bindings.MCP_AUTH_TOKEN?.trim();
  if (!configured) return false;
  const presented = bearerTokenFromRequest(request);
  return presented ? constantTimeEqual(presented, configured) : false;
}


const ROUTING_MODE = bindings.DARAZ_OAUTH_ROUTING_MODE?.trim() ?? "production";
const ROUTING_SECRET = bindings.DARAZ_OAUTH_ROUTING_SECRET?.trim() ?? "";
const PREVIEW_RELAY_URL = bindings.DARAZ_PREVIEW_RELAY_URL?.trim() ?? "";

async function exchangeDarazCode(code: string): Promise<Response> {
  const path = "/auth/token/create";
  const params: Record<string, string> = {
    app_key: bindings.DARAZ_APP_KEY.trim(),
    code: code.trim(),
    sign_method: "hmac",
    timestamp: Date.now().toString()
  };
  params.sign = await signDarazRequest(path, params, bindings.DARAZ_APP_SECRET.trim());
  const apiUrl = new URL(`https://api.daraz.pk/rest${path}`);
  for (const [key, value] of Object.entries(params)) apiUrl.searchParams.set(key, value);

  try {
    const response = await fetch(apiUrl.toString());
    const raw = await response.text();
    let result: Record<string, unknown> = {};
    try { result = JSON.parse(raw) as Record<string, unknown>; } catch { /* sanitized below */ }
    const tokenData = result.data && typeof result.data === "object" ? result.data as Record<string, unknown> : result;
    if (!response.ok || typeof tokenData.access_token !== "string") {
      console.error("Daraz token exchange failed", { status: response.status, code: result.code, request_id: result.request_id });
      return new Response("Daraz authorization failed. No token data was stored.", { status: 502 });
    }
    await bindings.DARAZ_TOKENS.put("daraz_token", JSON.stringify(withTokenExpiryMetadata(tokenData)));
    return new Response("Daraz seller authorization successful. You can close this page.", { status: 200 });
  } catch {
    console.error("Daraz token exchange network error");
    return new Response("Could not contact Daraz token service.", { status: 502 });
  }
}

async function handlePreviewRelay(request: Request): Promise<Response> {
  if (ROUTING_MODE !== "preview" || !ROUTING_SECRET) {
    return new Response("Not found", { status: 404 });
  }

  let body: Record<string, unknown>;
  try {
    body = await request.json() as Record<string, unknown>;
  } catch {
    return new Response("Invalid relay request.", { status: 400 });
  }

  const { code, state, timestamp, signature } = body;
  if (
    typeof code !== "string" || !code ||
    typeof state !== "string" ||
    typeof timestamp !== "string" ||
    typeof signature !== "string"
  ) return new Response("Invalid relay request.", { status: 400 });

  if (
    !(await verifyRelayRequest(code, state, timestamp, signature, ROUTING_SECRET)) ||
    !(await verifyPreviewState(state, ROUTING_SECRET))
  ) return new Response("Relay authentication failed.", { status: 401 });

  const stateKey = `daraz_oauth_state:${state}`;
  const savedState = await bindings.DARAZ_TOKENS.get(stateKey);
  if (!savedState || savedState !== state) {
    return new Response("Authorization state is invalid or already used.", { status: 400 });
  }

  await bindings.DARAZ_TOKENS.delete(stateKey);
  return exchangeDarazCode(code);
}

async function handleDarazCallback(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");

  if (!code || !returnedState) {
    return new Response("Authorization failed. Required parameters are missing.", { status: 400 });
  }

  if (returnedState.startsWith("preview.")) {
    if (ROUTING_MODE !== "production" || !ROUTING_SECRET || !PREVIEW_RELAY_URL) {
      return new Response("Preview authorization relay is not configured.", { status: 503 });
    }
    if (!(await verifyPreviewState(returnedState, ROUTING_SECRET))) {
      return new Response("Authorization state is invalid.", { status: 401 });
    }

    const timestamp = Date.now().toString();
    const signature = await signRelayRequest(code, returnedState, timestamp, ROUTING_SECRET);

    try {
      const relay = await fetch(PREVIEW_RELAY_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, state: returnedState, timestamp, signature })
      });
      if (!relay.ok) {
        console.error("Preview OAuth relay failed", { status: relay.status });
        return new Response("Preview authorization could not be completed.", { status: 502 });
      }
      return new Response("Preview Daraz seller authorization successful. You can close this page.", { status: 200 });
    } catch {
      console.error("Preview OAuth relay network error");
      return new Response("Preview authorization relay is unavailable.", { status: 502 });
    }
  }

  const stateKey = `daraz_oauth_state:${returnedState}`;
  const savedState = await bindings.DARAZ_TOKENS.get(stateKey);
  if (!savedState || returnedState !== savedState) {
    return new Response("Authorization failed. Please generate a new authorization link.", { status: 400 });
  }

  await bindings.DARAZ_TOKENS.delete(stateKey);
  return exchangeDarazCode(code);
}

function createServer() {
  const server = new McpServer({ name: "Daraz Seller Assistant", version: "2.0.0" });
  const client = new DarazClient(bindings);

  server.registerTool("get_daraz_authorization_link", {
    description: "Generate a secure link to authorize the existing Daraz Pakistan seller account.",
    inputSchema: z.object({})
  }, async () => {
    if (!bindings.DARAZ_APP_KEY || !bindings.DARAZ_APP_SECRET) {
      return textResult({ error: "Daraz application is not configured." });
    }
    if (ROUTING_MODE !== "preview" || !ROUTING_SECRET) {
      return textResult({ error: "Preview OAuth routing is not configured." });
    }
    const callbackUrl = "https://remote-mcp-server-authless.syed-zakria88.workers.dev/daraz/callback";
    const state = await createPreviewState(ROUTING_SECRET);
    await bindings.DARAZ_TOKENS.put(`daraz_oauth_state:${state}`, state, { expirationTtl: 600 });
    const authUrl = new URL("https://api.daraz.pk/oauth/authorize");
    authUrl.search = new URLSearchParams({
      response_type: "code",
      force_auth: "true",
      redirect_uri: callbackUrl,
      client_id: bindings.DARAZ_APP_KEY.trim(),
      country: "pk",
      state
    }).toString();
    return textResult({ authorization_url: authUrl.toString() });
  });

  server.registerTool("daraz_connection_status", {
    description: "Check whether the existing Daraz seller authorization is present without returning credentials.",
    inputSchema: z.object({})
  }, async () => {
    try {
      const token = await client.getToken();
      return textResult({ connected: true, account: token.account ?? "Authorized seller", country: token.country ?? "PK", token_saved: true });
    } catch {
      return textResult({ connected: false, token_saved: false });
    }
  });

  const productList = z.object({
    filter: z.enum(["all", "live", "inactive", "deleted", "image-missing", "pending", "rejected", "sold-out"]),
    update_before: z.string().optional(), create_before: z.string().optional(), create_after: z.string().optional(), update_after: z.string().optional(),
    limit: z.number().int().min(1).max(50).optional(), options: z.string().optional(), sku_seller_list: z.string().optional(), offset: z.number().int().min(0).max(10000).optional()
  });
  const productCreateValue = z.union([z.string().trim().min(1).max(1000), z.number().finite()]);
  const productCreateSku = z.object({
    seller_sku: z.string().trim().min(1).max(255),
    price: z.number().finite().positive(),
    quantity: z.number().int().min(0),
    attributes: z.record(z.string().trim().regex(/^[A-Za-z][A-Za-z0-9_]*$/), productCreateValue).optional(),
    images: z.array(z.string().url()).max(8).optional(),
    package_length: z.number().finite().positive().optional(),
    package_height: z.number().finite().positive().optional(),
    package_weight: z.number().finite().positive().optional(),
    package_width: z.number().finite().positive().optional(),
    package_content: z.string().trim().max(1000).optional()
  });
  const productCreateSchema = z.object({
    primary_category: z.string().trim().min(1).max(64),
    title: z.string().trim().min(1).max(255),
    description: z.string().trim().min(1).max(10000),
    attributes: z.record(z.string().trim().regex(/^[A-Za-z][A-Za-z0-9_]*$/), productCreateValue).optional(),
    images: z.array(z.string().url()).max(8).optional(),
    skus: z.array(productCreateSku).min(1).max(100),
    approval: z.literal("APPROVE THIS EXACT DARAZ PRODUCT CREATE").optional()
  });
  const orderList = z.object({
    update_before: z.string().optional(), update_after: z.string().optional(), created_before: z.string().optional(), created_after: z.string().optional(),
    sort_direction: z.enum(["ASC", "DESC"]).optional(), sort_by: z.enum(["created_at", "updated_at"]).optional(), offset: z.number().int().min(0).optional(), limt: z.number().int().min(1).max(100).optional(),
    status: z.enum(["unpaid", "pending", "canceled", "ready_to_ship", "delivered", "returned", "shipped", "failed", "topack", "toship"]).optional(), mp3_Order: z.number().int().optional()
  });
  const register = (name: string, description: string, inputSchema: z.ZodTypeAny, action: (input: any) => Promise<unknown>) => {
    server.registerTool(name, { description, inputSchema }, async (input) => {
      try { return textResult(await action(input)); } catch (error) { return errorResult(error); }
    });
  };
  const unavailable = (name: string, description: string) => register(name, description, z.object({}), async () => ({ available: false, reason: "Official endpoint and application permission are not yet verified; no Daraz request was sent." }));

  const productDetails = z.object({ item_id: z.string().trim().min(1).max(128), seller_sku: z.string().trim().min(1).max(255).optional() });
  register("daraz_list_products", "Read-only list of products. The documented filter is required; limit is capped at 50.", productList, (input) => client.listProducts(input));
  register("daraz_get_products", "Read-only list of products. The documented filter is required; limit is capped at 50.", productList, (input) => client.listProducts(input));
  register("daraz_get_product", "Read-only product details by item ID.", productDetails, (input) => client.getProduct(input.item_id, input.seller_sku));
  register("daraz_get_product_details", "Read-only product details by item ID.", productDetails, (input) => client.getProduct(input.item_id, input.seller_sku));
  register("daraz_create_product", "Create one Daraz product listing. Defaults to a complete preview; a real request requires the exact approval phrase and Preview-only write mode.", productCreateSchema, async (input) => {
    const { approval, ...productInput } = input as z.infer<typeof productCreateSchema>;
    const payload = buildCreateProductPayload(productInput as CreateProductInput);
    if (approval !== "APPROVE THIS EXACT DARAZ PRODUCT CREATE") {
      return { available: true, executable: false, approval_required: true, preview_only: true, payload, impact: "No Daraz request was sent and no seller data was changed.", next_step: "Review the payload, then submit the same fields with approval set to APPROVE THIS EXACT DARAZ PRODUCT CREATE after Preview permissions are verified." };
    }
    if (bindings.DARAZ_WRITE_MODE?.trim().toLowerCase() !== "preview") {
      return { available: false, executable: false, approval_required: true, reason: "Product creation is blocked unless DARAZ_WRITE_MODE=preview is explicitly configured. Production writes are disabled by default and no Daraz request was sent." };
    }
    return { available: true, executable: true, preview_only: false, result: await client.createProduct(payload, approval, bindings.DARAZ_WRITE_MODE), warning: "A Daraz product-create request was sent to the configured Preview-authorized account." };
  });
  unavailable("daraz_update_product", "Product updates are disabled until the official request contract and this app's permission are verified; no Daraz request is sent.");
  unavailable("daraz_update_product_price", "Price updates are disabled until the official request contract and this app's permission are verified; no Daraz request is sent.");
  unavailable("daraz_update_product_stock", "Stock updates are disabled until the official request contract and this app's permission are verified; no Daraz request is sent.");
  unavailable("daraz_update_product_status", "Product status changes are disabled until the official request contract and this app's permission are verified; no Daraz request is sent.");
  register("daraz_get_product_categories", "Read-only Daraz product category tree; exact parameter contract remains application-specific.", z.object({}), () => client.getCategories());
  register("daraz_get_product_attributes", "Read-only attributes for a primary category.", idSchema("primary_category_id"), (input) => client.getAttributes(input.primary_category_id));
  register("daraz_list_orders", "Read-only list of seller orders using the documented date/sort/status fields.", orderList, (input) => client.listOrders(input));
  register("daraz_get_orders", "Read-only list of seller orders using the documented date/sort/status fields.", orderList, (input) => client.listOrders(input));
  register("daraz_get_order", "Read-only order details by order ID.", idSchema("order_id"), (input) => client.getOrder(input.order_id));
  register("daraz_get_order_details", "Read-only order details by order ID.", idSchema("order_id"), (input) => client.getOrder(input.order_id));
  unavailable("daraz_get_order_items", "Order-item retrieval is unavailable until the official endpoint is verified.");
  unavailable("daraz_get_order_documents", "Order-document retrieval is unavailable until the official endpoint is verified.");
  unavailable("daraz_list_inventory", "Inventory read is unavailable until the official read endpoint is verified.");
  unavailable("daraz_get_price_quantity", "Price/quantity read is unavailable until the official read endpoint is verified.");
  unavailable("daraz_list_shipments", "Shipment listing is unavailable until the official Logistics endpoint is verified.");
  unavailable("daraz_get_shipment_status", "Shipment status is unavailable until the official Logistics endpoint is verified.");
  unavailable("daraz_list_shipment_providers", "Shipment providers are unavailable until the official Logistics endpoint is verified.");
  unavailable("daraz_list_returns", "Returns are unavailable until the official Return and Refund endpoint is verified.");
  unavailable("daraz_get_return", "Return details are unavailable until the official Return and Refund endpoint is verified.");
  unavailable("daraz_get_refund_status", "Refund status is unavailable until the official Return and Refund endpoint is verified.");
  unavailable("daraz_list_vouchers", "Seller vouchers are unavailable until the official Seller Voucher endpoint is verified.");
  unavailable("daraz_get_voucher", "Voucher details are unavailable until the official Seller Voucher endpoint is verified.");
  unavailable("daraz_list_campaigns", "Campaigns are unavailable until the official campaign endpoint is verified.");
  unavailable("daraz_get_campaign", "Campaign details are unavailable until the official campaign endpoint is verified.");

  for (const tool of phase2Tools) {
    register(tool.name, tool.description, tool.schema, async (input) => makePreview(tool.name, tool.endpoint, input));
  }

  return server;
}

const handler = createMcpHandler(createServer);

export default {
  async fetch(request: Request, workerEnv: unknown, ctx: ExecutionContext) {
    const url = new URL(request.url);
    if (url.pathname === "/daraz/oauth-relay") {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      return handlePreviewRelay(request);
    }
    if (url.pathname === "/daraz/callback") {
      if (request.method !== "GET") return new Response("Method not allowed", { status: 405 });
      return handleDarazCallback(request);
    }
    if (!(await isAuthorized(request))) return new Response("Unauthorized", { status: 401 });
    try {
      return await handler(request, workerEnv, ctx);
    } catch {
      return new Response("MCP request failed", { status: 500 });
    }
  }
} satisfies ExportedHandler;
