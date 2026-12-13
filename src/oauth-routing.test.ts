import { describe, expect, it } from "vitest";
import {
  createPreviewState,
  verifyPreviewState,
  signRelayRequest,
  verifyRelayRequest
} from "./oauth-routing";

describe("OAuth callback routing security", () => {
  const secret = "test-only-routing-secret";

  it("accepts a valid Preview state", async () => {
    const state = await createPreviewState(secret);
    expect(await verifyPreviewState(state, secret)).toBe(true);
  });

  it("rejects a modified or incorrectly signed state", async () => {
    const state = await createPreviewState(secret);
    expect(await verifyPreviewState(state + "x", secret)).toBe(false);
    expect(await verifyPreviewState(state, "wrong-secret")).toBe(false);
  });

  it("accepts a valid signed relay request", async () => {
    const timestamp = Date.now().toString();
    const state = await createPreviewState(secret);
    const signature = await signRelayRequest("test-code", state, timestamp, secret);

    expect(await verifyRelayRequest(
      "test-code", state, timestamp, signature, secret
    )).toBe(true);
  });

  it("rejects timestamps outside the five-minute window and malformed timestamps", async () => {
    const state = await createPreviewState(secret);
    const now = Date.now();
    const expired = (now - 300001).toString();
    const signature = await signRelayRequest("test-code", state, expired, secret);

    expect(await verifyRelayRequest("test-code", state, expired, signature, secret, now)).toBe(false);
    expect(await verifyRelayRequest("test-code", state, "not-a-timestamp", signature, secret, now)).toBe(false);
  });

  it("rejects altered, expired, and incorrectly signed relay requests", async () => {
    const timestamp = Date.now().toString();
    const state = await createPreviewState(secret);
    const signature = await signRelayRequest("test-code", state, timestamp, secret);

    expect(await verifyRelayRequest("altered-code", state, timestamp, signature, secret)).toBe(false);
    expect(await verifyRelayRequest("test-code", state, timestamp, signature, "wrong-secret")).toBe(false);
    expect(await verifyRelayRequest("test-code", state, "1", signature, secret)).toBe(false);
  });
});
