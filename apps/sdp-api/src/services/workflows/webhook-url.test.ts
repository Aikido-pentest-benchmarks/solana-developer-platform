import { describe, expect, it } from "vitest";
import { checkWebhookUrlSyntax, isPrivateAddress } from "./webhook-url";

describe("checkWebhookUrlSyntax", () => {
  it.each([
    "https://[::ffff:169.254.169.254]/",
    "https://[::ffff:10.0.0.1]/hook",
    "https://[::ffff:a9fe:a9fe]/",
    "https://[::a9fe:a9fe]/",
    "https://[::127.0.0.1]/",
    "https://[::1]/",
    "https://[64:ff9b::a9fe:a9fe]/",
    "https://[2002:a9fe:a9fe::1]/",
    "https://[fd00::1]/",
    "https://[fe80::1]/",
    "https://[fec0::1]/",
    "https://169.254.169.254/",
    "https://localhost/",
    "https://metadata.google.internal/",
  ])("rejects %s", (url) => {
    expect(checkWebhookUrlSyntax(url)).toEqual({ ok: false, reason: "PRIVATE_HOST" });
  });

  it("rejects non-https and invalid urls", () => {
    expect(checkWebhookUrlSyntax("http://example.com/")).toEqual({
      ok: false,
      reason: "INSECURE_SCHEME",
    });
    expect(checkWebhookUrlSyntax("not a url")).toEqual({ ok: false, reason: "INVALID_URL" });
  });

  it("accepts a public https hostname", () => {
    expect(checkWebhookUrlSyntax("https://hooks.example.com/sdp").ok).toBe(true);
  });
});

describe("isPrivateAddress", () => {
  it("treats mapped/translated IPv6 by the embedded IPv4", () => {
    expect(isPrivateAddress("::ffff:8.8.8.8")).toBe(false);
    expect(isPrivateAddress("::ffff:808:808")).toBe(false);
    expect(isPrivateAddress("64:ff9b::808:808")).toBe(false);
    expect(isPrivateAddress("2002:808:808::1")).toBe(false);
    expect(isPrivateAddress("::ffff:192.168.1.1")).toBe(true);
    expect(isPrivateAddress("64:ff9b::c0a8:101")).toBe(true);
  });

  it("allows a public global IPv6 address and fails closed on garbage", () => {
    expect(isPrivateAddress("2606:4700:4700::1111")).toBe(false);
    expect(isPrivateAddress("::ffff:zz")).toBe(true);
    expect(isPrivateAddress("1:2:3:4:5:6:7:8:9")).toBe(true);
  });
});
