/**
 * File: src/index.ts
 * Purpose:
 *   Cloudflare Worker HTTP entry point exposing /health and authenticated POST /api/compare routes
 *   and dispatching comparison workloads to target-keyed ComparisonAgent Durable Objects.
 * Responsibilities:
 *   - Re-exports the ComparisonAgent Durable Object class required by Wrangler bindings.
 *   - Serves GET /health for liveness/model checks without authentication.
 *   - Enforces constant-time Bearer token validation against env.AGENT_SHARED_SECRET on POST /api/compare.
 *   - Parses and validates incoming payloads with ComparisonRequestSchema (Zod) before routing via getAgentByName.
 *   - Attaches X-Comparison-Mode and X-Comparison-Model headers to JSON responses for ThreatLens.Api.
 * Inputs / Outputs & Key Dependencies:
 *   - Called server-to-server by ThreatLens.Api/Services/ComparisonAgentClient.cs.
 *   - Depends on agents (getAgentByName), zod, src/agent.ts, and src/schemas.ts.
 * Failure / Fallback Behavior:
 *   - Denies all /api/compare requests with HTTP 401 if AGENT_SHARED_SECRET is unset or mismatched.
 *   - Returns HTTP 400 with flattened Zod validation issues on malformed request JSON.
 *   - Returns HTTP 404 for unknown routes.
 */

import { getAgentByName } from "agents";
import { z } from "zod";
import { ComparisonAgent, type Env } from "./agent.ts";
import { ComparisonRequestSchema } from "./schemas.ts";

export { ComparisonAgent };

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
};

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let mismatch = 0;
  for (let i = 0; i < a.length; i++) {
    mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return mismatch === 0;
}

function isAuthorized(request: Request, env: Env): boolean {
  const expectedSecret = env.AGENT_SHARED_SECRET?.trim();
  if (!expectedSecret) {
    // Require a configured secret to prevent unintended unauthenticated access
    return false;
  }

  const authHeader = request.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return false;
  }

  const provided = authHeader.slice("Bearer ".length).trim();
  return constantTimeEqual(provided, expectedSecret);
}

/**
 * Worker fetch handler serving /health and authenticated POST /api/compare requests.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/health" && request.method === "GET") {
      return new Response(
        JSON.stringify({
          status: "ok",
          model: env.AI_MODEL ?? "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
        }),
        { status: 200, headers: JSON_HEADERS }
      );
    }

    if (url.pathname === "/api/compare" && request.method === "POST") {
      if (!isAuthorized(request, env)) {
        return new Response(
          JSON.stringify({
            error: "Unauthorized",
            message: "Missing or invalid Bearer token.",
          }),
          { status: 401, headers: JSON_HEADERS }
        );
      }

      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return new Response(
          JSON.stringify({
            error: "Bad Request",
            message: "Request body must be valid JSON.",
          }),
          { status: 400, headers: JSON_HEADERS }
        );
      }

      const parsed = ComparisonRequestSchema.safeParse(body);
      if (!parsed.success) {
        return new Response(
          JSON.stringify({
            error: "Validation Error",
            details: z.flattenError(parsed.error),
          }),
          { status: 400, headers: JSON_HEADERS }
        );
      }

      const agentKey = `${parsed.data.targetType.toLowerCase()}:${parsed.data.target.toLowerCase()}`;
      const agent = await getAgentByName<Env, ComparisonAgent>(
        env.ComparisonAgent,
        agentKey
      );
      const result = await agent.compare(parsed.data);

      return new Response(JSON.stringify(result.report), {
        status: 200,
        headers: {
          ...JSON_HEADERS,
          "X-Comparison-Mode": result.mode,
          "X-Comparison-Model": result.modelUsed,
        },
      });
    }

    return new Response(
      JSON.stringify({ error: "Not Found" }),
      { status: 404, headers: JSON_HEADERS }
    );
  },
};
