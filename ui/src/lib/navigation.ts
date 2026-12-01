export type RouteId = "replay" | "provenance" | "permissions" | "compare" | "approvals" | "evidence" | "sandbox";

const ROUTES: RouteId[] = ["replay", "provenance", "permissions", "compare", "approvals", "evidence", "sandbox"];

export function routeFromHash(hash: string): RouteId {
  const candidate = hash.replace(/^#\/?/, "").split("/")[0] as RouteId;
  return ROUTES.includes(candidate) ? candidate : "replay";
}
