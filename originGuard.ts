import type { Request, Response, NextFunction } from "express";
import { timingSafeEqual } from "crypto";

const HEALTH_PATHS = ["/health", "/healthz", "/_health"];

function isProduction(): boolean {
  return process.env.NODE_ENV === "production";
}

export function validateOriginSecret(): void {
  if (!isProduction()) {
    console.log("[OriginGuard] Development mode: middleware disabled");
    return;
  }
  const secret = process.env.ORIGIN_SECRET;
  if (!secret || secret.length === 0) {
    console.error(
      "[OriginGuard] FATAL: ORIGIN_SECRET is not set in production. App will block all requests."
    );
    return;
  }
  console.log("[OriginGuard] Production mode: middleware active");
}

function safeCompare(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function originGuard(req: Request, res: Response, next: NextFunction) {
  if (!isProduction()) return next();

  if (HEALTH_PATHS.some((p) => req.path === p || req.path.startsWith(p + "/"))) {
    return next();
  }

  const expected = process.env.ORIGIN_SECRET || "";
  const provided = req.headers["x-origin-auth"];
  const providedStr = Array.isArray(provided) ? provided[0] : provided;

  if (!expected) {
    console.warn(
      `[OriginGuard] Blocked: ${req.method} ${req.path} (no secret configured)`
    );
    return res.status(403).json({ error: "Forbidden" });
  }

  if (typeof providedStr !== "string" || !safeCompare(providedStr, expected)) {
    console.warn(`[OriginGuard] Blocked: ${req.method} ${req.path}`);
    return res.status(403).json({ error: "Forbidden" });
  }

  return next();
}
