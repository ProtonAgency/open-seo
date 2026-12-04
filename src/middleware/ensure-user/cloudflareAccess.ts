import { env } from "cloudflare:workers";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { AppError } from "@/server/lib/errors";
import { resolveDelegatedContext } from "./delegated";
import type { EnsuredUserContext } from "./types";

const jwksByTeamDomain = new Map<
  string,
  ReturnType<typeof createRemoteJWKSet>
>();

function getJwks(teamDomain: string) {
  const existing = jwksByTeamDomain.get(teamDomain);
  if (existing) {
    return existing;
  }

  const jwks = createRemoteJWKSet(
    new URL(`${teamDomain}/cdn-cgi/access/certs`),
  );

  jwksByTeamDomain.set(teamDomain, jwks);

  return jwks;
}

function getValidatedTeamDomain(teamDomain: string) {
  const normalizedTeamDomain = teamDomain.trim().replace(/\/+$/, "");

  try {
    const parsed = new URL(normalizedTeamDomain);

    if (parsed.protocol !== "https:") {
      throw new Error("TEAM_DOMAIN must use https");
    }

    return parsed.origin;
  } catch {
    throw new AppError(
      "AUTH_CONFIG_MISSING",
      "TEAM_DOMAIN must be a full https URL like https://your-team.cloudflareaccess.com",
    );
  }
}

function getServiceTokenIdentity() {
  const clientId = env.MCP_SERVICE_TOKEN_CLIENT_ID?.trim();
  const userId = env.MCP_SERVICE_TOKEN_USER_ID?.trim();
  const userEmail = env.MCP_SERVICE_TOKEN_USER_EMAIL?.trim();

  if (!clientId || !userId || !userEmail) {
    return null;
  }

  return { clientId, userId, userEmail };
}

export async function resolveCloudflareAccessContext(
  headers: Headers,
): Promise<EnsuredUserContext> {
  const teamDomain = env.TEAM_DOMAIN
    ? getValidatedTeamDomain(env.TEAM_DOMAIN)
    : null;
  const policyAud = env.POLICY_AUD?.trim() || null;

  if (!teamDomain || !policyAud) {
    throw new AppError(
      "AUTH_CONFIG_MISSING",
      "Missing Cloudflare Access configuration",
    );
  }

  const token = headers.get("cf-access-jwt-assertion");

  if (!token) {
    throw new AppError("UNAUTHENTICATED");
  }

  try {
    const jwks = getJwks(teamDomain);
    const { payload } = await jwtVerify(token, jwks, {
      issuer: teamDomain,
      audience: policyAud,
    });
    const userId = typeof payload.sub === "string" ? payload.sub : null;
    const userEmail = typeof payload.email === "string" ? payload.email : null;

    if (userId && userEmail) {
      return resolveDelegatedContext(userId, userEmail);
    }

    // Access service tokens (machine clients such as MCP connectors) carry no
    // user identity: `sub` is empty and the token's client ID is in
    // `common_name`. Map one configured service token to a fixed user.
    const serviceToken = getServiceTokenIdentity();
    if (
      serviceToken &&
      typeof payload.common_name === "string" &&
      payload.common_name === serviceToken.clientId
    ) {
      return resolveDelegatedContext(
        serviceToken.userId,
        serviceToken.userEmail,
      );
    }

    throw new AppError("UNAUTHENTICATED");
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }

    throw new AppError("UNAUTHENTICATED");
  }
}
