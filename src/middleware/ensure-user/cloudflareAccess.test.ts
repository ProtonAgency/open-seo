import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  env: {} as Record<string, string | undefined>,
  jwtVerify: vi.fn(),
  resolveDelegatedContext: vi.fn(),
}));

vi.mock("cloudflare:workers", () => ({ env: mocks.env }));
vi.mock("jose", () => ({
  createRemoteJWKSet: vi.fn(() => ({})),
  jwtVerify: mocks.jwtVerify,
}));
vi.mock("./delegated", () => ({
  resolveDelegatedContext: mocks.resolveDelegatedContext,
}));

import { resolveCloudflareAccessContext } from "./cloudflareAccess";

const headers = new Headers({ "cf-access-jwt-assertion": "token" });

describe("resolveCloudflareAccessContext", () => {
  beforeEach(() => {
    for (const key of Object.keys(mocks.env)) delete mocks.env[key];
    Object.assign(mocks.env, {
      TEAM_DOMAIN: "https://team.cloudflareaccess.com",
      POLICY_AUD: "aud",
    });
    mocks.resolveDelegatedContext.mockResolvedValue({ userId: "resolved" });
  });

  it("resolves a user identity token", async () => {
    mocks.jwtVerify.mockResolvedValue({
      payload: { sub: "user-1", email: "a@example.com" },
    });

    await resolveCloudflareAccessContext(headers);

    expect(mocks.resolveDelegatedContext).toHaveBeenCalledWith(
      "user-1",
      "a@example.com",
    );
  });

  it("maps the configured service token to its fixed user", async () => {
    Object.assign(mocks.env, {
      MCP_SERVICE_TOKEN_CLIENT_ID: "client.access",
      MCP_SERVICE_TOKEN_USER_ID: "user-2",
      MCP_SERVICE_TOKEN_USER_EMAIL: "b@example.com",
    });
    mocks.jwtVerify.mockResolvedValue({
      payload: { sub: "", common_name: "client.access" },
    });

    await resolveCloudflareAccessContext(headers);

    expect(mocks.resolveDelegatedContext).toHaveBeenCalledWith(
      "user-2",
      "b@example.com",
    );
  });

  it("rejects a service token that does not match the configured one", async () => {
    Object.assign(mocks.env, {
      MCP_SERVICE_TOKEN_CLIENT_ID: "client.access",
      MCP_SERVICE_TOKEN_USER_ID: "user-2",
      MCP_SERVICE_TOKEN_USER_EMAIL: "b@example.com",
    });
    mocks.jwtVerify.mockResolvedValue({
      payload: { sub: "", common_name: "other.access" },
    });

    await expect(resolveCloudflareAccessContext(headers)).rejects.toThrow(
      "UNAUTHENTICATED",
    );
    expect(mocks.resolveDelegatedContext).not.toHaveBeenCalled();
  });

  it("rejects service tokens when no mapping is configured", async () => {
    mocks.jwtVerify.mockResolvedValue({
      payload: { sub: "", common_name: "client.access" },
    });

    await expect(resolveCloudflareAccessContext(headers)).rejects.toThrow(
      "UNAUTHENTICATED",
    );
  });
});
