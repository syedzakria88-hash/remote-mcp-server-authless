import { z } from "zod";

export const phase2Tools = [
  { name: "daraz_prepare_product_update", description: "Prepare a product listing update preview. Never sends a Daraz write request.", schema: z.object({ item_id: z.string().trim().min(1).max(128), title: z.string().max(255).optional(), description: z.string().max(10000).optional(), attributes: z.record(z.string(), z.unknown()).optional() }), endpoint: "UNVERIFIED — official product update endpoint not assigned" },
  { name: "daraz_prepare_image_update", description: "Prepare a product image update preview. Never uploads or changes images.", schema: z.object({ item_id: z.string().trim().min(1).max(128), image_urls: z.array(z.string().url()).min(1).max(20) }), endpoint: "UNVERIFIED — official image endpoint not assigned" },
  { name: "daraz_prepare_price_update", description: "Prepare a price update preview. Never sends a price change.", schema: z.object({ sku_id: z.string().trim().min(1).max(128), price: z.number().finite().positive() }), endpoint: "UNVERIFIED — execution disabled until permission verification" },
  { name: "daraz_prepare_inventory_update", description: "Prepare a stock quantity update preview. Never sends an inventory change.", schema: z.object({ sku_id: z.string().trim().min(1).max(128), quantity: z.number().int().min(0) }), endpoint: "UNVERIFIED — execution disabled until permission verification" },
  { name: "daraz_prepare_voucher", description: "Prepare a seller voucher preview. Never creates or changes a voucher.", schema: z.object({ name: z.string().trim().min(1).max(255), discount: z.number().finite().positive(), start_at: z.string().trim().min(1), end_at: z.string().trim().min(1) }), endpoint: "UNVERIFIED — official voucher endpoint not assigned" },
  { name: "daraz_prepare_campaign", description: "Prepare a campaign preview. Never creates or enrolls in a campaign.", schema: z.object({ campaign_id: z.string().trim().min(1).max(128), action: z.enum(["create", "enroll", "update", "withdraw"]), details: z.record(z.string(), z.unknown()).optional() }), endpoint: "UNVERIFIED — official campaign endpoint not assigned" },
  { name: "daraz_prepare_order_action", description: "Prepare an order/shipment/refund action preview. Never changes order state.", schema: z.object({ order_id: z.string().trim().min(1).max(128), action: z.enum(["process", "ship", "cancel", "refund"]), reason: z.string().max(1000).optional() }), endpoint: "UNVERIFIED — official order-action endpoint not assigned" }
] as const;

export function makePreview(name: string, endpoint: string, input: unknown) {
  return { approval_required: true, executable: false, phase: 2, tool: name, endpoint, current_value: "Not fetched in preview-only mode", proposed_value: input, impact: "No Daraz data has been changed and no write request has been sent.", next_step: "A separate explicit approval and a capability-verified execution tool are required." };
}
