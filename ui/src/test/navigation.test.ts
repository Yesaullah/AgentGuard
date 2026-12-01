import { describe, expect, it } from "vitest";
import { routeFromHash } from "@/lib/navigation";

describe("hash routing", () => {
  it("reads each screen from the location hash", () => {
    expect(routeFromHash("#/provenance")).toBe("provenance");
    expect(routeFromHash("#/evidence")).toBe("evidence");
  });

  it("uses attack replay for empty or unknown hashes", () => {
    expect(routeFromHash("")).toBe("replay");
    expect(routeFromHash("#/not-a-screen")).toBe("replay");
  });
});
