import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";

describe("Phase 4 Notifications", () => {
  it("removes INITIAL_NOTIFICATIONS mock import and initializes empty notifications", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../lib/store.ts"),
      "utf-8"
    );
    expect(src).not.toContain("INITIAL_NOTIFICATIONS");
    expect(src).not.toContain("@/lib/data/notifications");
    expect(src).toContain("notifications: [],");
    expect(src).toContain("unreadCount: 0,");
  });
});
