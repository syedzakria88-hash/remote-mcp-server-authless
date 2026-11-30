
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHandler } from "agents/mcp/server";
import { env } from "cloudflare:workers";
import { z } from "zod";

interface DarazEnv {
  DARAZ_APP_KEY: string;
  DARAZ_APP_SECRET: string;
  DARAZ_TOKENS: KVNamespace;
}

const CALLBACK_URL =
  "https://remote-mcp-server-authless.syed-zakria88.workers.dev/daraz/callback";

const bindings = env as unknown as DarazEnv;

async function signRequest(
  path: string,
  params: Record<string, string>,
  secret: string
): Promise<string> {
  const sorted = Object.keys(params).sort();

  const message =
    path + sorted.map((key) => key + params[key]).join("");

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    new TextEncoder().encode(message)
  );

  return Array.from(new Uint8Array(signature))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

function getDarazErrorDetails(
  result: Record<string, any>
): Record<string, string> {
  const data =
    result.data && typeof result.data === "object"
      ? result.data
      : {};

  const details: Record<string, string> = {};

  const fields = [
    "code",
    "type",
    "message",
    "msg",
    "request_id",
    "requestId",
    "detail",
    "error"
  ];

  for (const field of fields) {
    const value = result[field] ?? data[field];

    if (
      typeof value === "string" ||
      typeof value === "number"
    ) {
      details[field] = String(value).slice(0, 500);
    }
  }

  return details;
}

async function handleDarazCallback(
  request: Request
): Promise<Response> {
  const url = new URL(request.url);

  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");

  const stateKey = returnedState
    ? `daraz_oauth_state:${returnedState}`
    : null;

  const savedState = stateKey
    ? await bindings.DARAZ_TOKENS.get(stateKey)
    : null;

  if (
    !code ||
    !returnedState ||
    !savedState ||
    returnedState !== savedState
  ) {
    return new Response(
      "Authorization failed. Missing or invalid authorization state. Please generate a new authorization link.",
      { status: 400 }
    );
  }

  if (stateKey) {
    await bindings.DARAZ_TOKENS.delete(stateKey);
  }

  const path = "/auth/token/create";

  const params: Record<string, string> = {
    app_key: bindings.DARAZ_APP_KEY.trim(),
    code: code.trim(),
    sign_method: "hmac",
    timestamp: Date.now().toString()
  };

  params.sign = await signRequest(
    path,
    params,
    bindings.DARAZ_APP_SECRET.trim()
  );

  const apiUrl = new URL(
    "https://api.daraz.com/rest" + path
  );

  for (const [key, value] of Object.entries(params)) {
    apiUrl.searchParams.set(key, value);
  }

  try {
    const apiResponse = await fetch(apiUrl.toString());

    const responseText = await apiResponse.text();

    let result: Record<string, any>;

    try {
      result = JSON.parse(responseText);
    } catch {
      result = {};
    }

    const tokenData =
      result.data && typeof result.data === "object"
        ? result.data
        : result;

    if (!apiResponse.ok || !tokenData.access_token) {
      const details = getDarazErrorDetails(result);

      const diagnosticBody = responseText.slice(0, 1200);
      const responseHeaders = {
        server: apiResponse.headers.get("server") ?? "",
        cfRay: apiResponse.headers.get("cf-ray") ?? "",
        contentType: apiResponse.headers.get("content-type") ?? ""
      };

      console.error("Daraz token exchange failed", {
        httpStatus: apiResponse.status,
        responseHeaders,
        responseBody: diagnosticBody,
        ...details
      });

      return new Response(
        "Daraz token exchange failed.\n\n" +
        "HTTP status: " + apiResponse.status +
        "\nDaraz error details:\n" +
        JSON.stringify(details, null, 2) +
        "\nResponse diagnostics:\n" +
        JSON.stringify({ responseHeaders, responseBody: diagnosticBody }, null, 2) +
        "\n\nPlease share this error message without any authorization code or secret.",
        { status: 502 }
      );
    }

    await bindings.DARAZ_TOKENS.put(
      "daraz_token",
      JSON.stringify(tokenData)
    );

    return new Response(
      "Daraz seller authorization successful! Your access token has been stored securely. You can close this page.",
      { status: 200 }
    );

  } catch (error) {
    console.error(
      "Daraz token exchange network error:",
      error instanceof Error ? error.message : "Unknown error"
    );

    return new Response(
      "Could not contact Daraz token service. Please check Workers Logs.",
      { status: 502 }
    );
  }
}

function createServer() {
  const server = new McpServer({
    name: "Daraz Seller Assistant",
    version: "1.0.0"
  });

  server.registerTool(
    "get_daraz_authorization_link",
    {
      description:
        "Generate a secure link to authorize your own Daraz Pakistan seller account.",
      inputSchema: z.object({})
    },
    async () => {
      if (!bindings.DARAZ_APP_KEY) {
        return {
          content: [{
            type: "text",
            text: "Daraz App Key is missing."
          }]
        };
      }

      const state = crypto.randomUUID();

      await bindings.DARAZ_TOKENS.put(
        `daraz_oauth_state:${state}`,
        state,
        { expirationTtl: 600 }
      );

      const authUrl = new URL(
        "https://api.daraz.pk/oauth/authorize"
      );

      authUrl.search = new URLSearchParams({
        response_type: "code",
        force_auth: "true",
        redirect_uri: CALLBACK_URL,
        client_id: bindings.DARAZ_APP_KEY.trim(),
        country: "cb",
        state
      }).toString();

      return {
        content: [{
          type: "text",
          text:
            "Open this link and authorize your Daraz Pakistan seller account:\n" +
            authUrl.toString()
        }]
      };
    }
  );

  server.registerTool(
    "daraz_connection_status",
    {
      description:
        "Check whether the Daraz seller account has been authorized.",
      inputSchema: z.object({})
    },
    async () => {
      const saved =
        await bindings.DARAZ_TOKENS.get("daraz_token");

      if (!saved) {
        return {
          content: [{
            type: "text",
            text:
              "Daraz seller account is not authorized yet. First use get_daraz_authorization_link."
          }]
        };
      }

      const token = JSON.parse(saved);

      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            connected: true,
            account: token.account ?? "Authorized seller",
            country: token.country ?? "PK",
            token_saved: true
          }, null, 2)
        }]
      };
    }
  );

  return server;
}

const handler = createMcpHandler(createServer);

export default {
  async fetch(request, workerEnv, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/daraz/callback") {
      if (request.method !== "GET") {
        return new Response(
          "Method not allowed",
          { status: 405 }
        );
      }

      return handleDarazCallback(request);
    }

    return handler(request, workerEnv, ctx);
  }
} satisfies ExportedHandler;
