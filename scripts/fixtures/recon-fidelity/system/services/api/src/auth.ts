import type { NextFunction, Request, Response } from "express";
import { verifySession } from "./session";

/** Every route below `/v1` passes through this: a valid session cookie or 401. */
export function requireSession(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const session = verifySession(req.cookies.session);
  if (!session) return res.status(401).end();
  req.session = session;
  next();
}

/** 403 unless the `:tenantId` in the path is the signed-in user's tenant. */
export function requireTenant(req: Request, res: Response, next: NextFunction) {
  if (req.params.tenantId !== req.session.tenantId)
    return res.status(403).end();
  next();
}

/** Runner requests carry a per-tenant token issued when the runner was registered. */
export function requireRunnerToken(
  req: Request,
  res: Response,
  next: NextFunction,
) {
  const tenantId = lookupRunnerToken(req.header("x-runner-token"));
  if (!tenantId) return res.status(401).end();
  req.session = { tenantId, role: "runner" };
  next();
}

declare function lookupRunnerToken(token?: string): string | undefined;
