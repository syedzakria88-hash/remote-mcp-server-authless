# Daraz Pakistan Seller MCP

This repository contains a Cloudflare Worker MCP server for a Daraz Pakistan seller account.

## Security

The MCP endpoint requires a bearer token configured as the encrypted Cloudflare Worker secret `MCP_AUTH_TOKEN`:

```http
Authorization: Bearer <MCP_AUTH_TOKEN>
```

Do not commit this value or place it in `wrangler.jsonc`. The Daraz OAuth callback at `/daraz/callback` remains reachable for Daraz redirects. Existing `DARAZ_TOKENS`, `DARAZ_APP_KEY`, and `DARAZ_APP_SECRET` are preserved.

## Confirmed local scope

The implementation exposes validated read-only tools for the documented Pakistan product and order paths. Canonical names are `daraz_get_products`, `daraz_get_product_details`, `daraz_get_orders`, and `daraz_get_order_details`; the earlier `daraz_list_products`, `daraz_get_product`, `daraz_list_orders`, and `daraz_get_order` names remain as compatible aliases.

- `/products/get` for product lists. The documented `filter` is required; `limit` is capped at 50 and `offset` at 10,000.
- `/product/item/get` for item ID or seller SKU lookup.
- `/category/tree/get` and `/category/attributes/get`, with application-specific parameter support still subject to API Explorer verification.
- `/orders/get` with documented date, status, sorting, offset, and `limt` parameters.
- `/order/get` with required order ID.
- `/product/create` is documented by Daraz and is exposed as `daraz_create_product`. The tool builds the documented XML payload and returns a complete preview by default. No Daraz request is sent unless the exact approval phrase `APPROVE THIS EXACT DARAZ PRODUCT CREATE` is supplied and `DARAZ_WRITE_MODE=preview` is explicitly configured. Production writes remain disabled by default. Product updates, price/quantity changes, and status changes remain disabled pending verification of their full request contracts and application permissions.

Product updates, image upload/assignment, price and quantity updates, inventory reads, order items/documents and any separate order-status operation, shipments, returns/refunds, seller information, finance, account performance, seller vouchers, and campaigns remain unavailable until their exact official endpoint contracts and this application's permissions are verified. The implementation does not call guessed endpoints such as the previous shipment-provider mapping.

The product-create preview accepts a primary category, title, description, category attributes, product images, and one or more SKUs with seller SKU, price, quantity, SKU attributes, SKU images, and package fields. Category attributes should be obtained first with `daraz_get_product_attributes`; the final create request remains subject to Daraz's category validation and the application's create permission.

All Daraz errors and returned data are redacted for token-like fields, signed URLs, bearer values, nested JSON strings, and sensitive query parameters. New OAuth token exchanges record absolute access- and refresh-token expiry timestamps. If a stored access token is expired and a refresh token remains usable, the client calls the documented `/auth/token/refresh` endpoint and writes the rotated token to the existing `DARAZ_TOKENS` key only after a successful response. Expired tokens without a refresh token fail closed. Older records with no absolute expiry timestamp cannot be safely aged from `expires_in` alone and are not proactively refreshed; the next successful OAuth exchange records the required metadata.

## Phase 2 previews

Preview-only preparation tools remain available for product editing, image changes, price, stock, voucher, campaign, and order actions. They return an approval-required preview and never send a Daraz write request. The official API reference names additional product endpoints, but their exact contracts and application permissions still require API Explorer evidence before execution is enabled.

## Development

```bash
npm install
npm run type-check
npm test
npx oxlint src package.json
```

`npm run deploy` is not part of this local correction. No production deployment or GitHub push is included.
