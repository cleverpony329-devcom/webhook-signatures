import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { HEADER, sign, verify, verifyRequest } from "../src/index.js";

const SECRET = "a-long-secret-for-the-tests";
const OTHER = "another-secret-for-the-tests";
const NOW = 1_800_000_000_000;
const BODY = '{"event":"paid","name":"Zoë"}';
const check = (body: string | Uint8Array, header: string | null, secrets: string | string[] = SECRET) =>
  verify(body, header, secrets, { now: NOW });

describe("verify", () => {
  it("accepts its own signature, as text or bytes", () => {
    const header = sign(BODY, SECRET, NOW);
    expect(check(BODY, header)).toEqual({ ok: true, timestamp: NOW / 1000 });
    expect(check(new TextEncoder().encode(BODY), header).ok).toBe(true);
  });

  it("uses the documented format", () => {
    const expected = createHmac("sha256", SECRET).update(`1800000000.${BODY}`).digest("hex");
    expect(sign(BODY, SECRET, NOW)).toBe(`t=1800000000,v1=${expected}`);
  });

  it("rejects a changed body, secret or timestamp", () => {
    const header = sign(BODY, SECRET, NOW);
    const mismatch = { ok: false, reason: "mismatch" };
    expect(check(`${BODY} `, header)).toEqual(mismatch);
    expect(check(BODY, header, OTHER)).toEqual(mismatch);
    expect(check(BODY, header.replace("t=1800000000", "t=1800000001"))).toEqual(mismatch);
  });

  it.each([
    [300, true],
    [301, false],
    [-300, true],
    [-301, false],
  ])("with a timestamp %d seconds old, ok is %s", (age, ok) => {
    expect(check(BODY, sign(BODY, SECRET, NOW - age * 1000)).ok).toBe(ok);
  });

  it("supports replacing a secret from either side", () => {
    expect(check(BODY, sign(BODY, [SECRET, OTHER], NOW), OTHER).ok).toBe(true);
    expect(check(BODY, sign(BODY, SECRET, NOW), [OTHER, SECRET]).ok).toBe(true);
  });

  it("skips signature versions it doesn't know", () => {
    expect(check(BODY, `${sign(BODY, SECRET, NOW)},v2=abc`).ok).toBe(true);
  });

  it.each([
    [null, "missing"],
    ["", "missing"],
    ["nonsense", "malformed"],
    ["t=1800000000", "malformed"],
    ["t=1800000000,v1=abc", "malformed"],
    [`t=1,t=2,v1=${"a".repeat(64)}`, "malformed"],
    [`t=1e3,v1=${"a".repeat(64)}`, "malformed"],
    ["x".repeat(2000), "malformed"],
  ])("rejects header %j as %s", (header, reason) => {
    expect(check(BODY, header)).toEqual({ ok: false, reason });
  });

  it.each(["", "short", []])("refuses weak secrets: %j", (secret) => {
    expect(() => sign(BODY, secret)).toThrow("at least");
    expect(() => verify(BODY, "t=1", secret)).toThrow("at least");
  });
});

it("verifies a Fetch API request and returns the raw body", async () => {
  const headers = { [HEADER]: sign(BODY, SECRET, NOW) };
  const request = new Request("https://example.com/hook", { method: "POST", body: BODY, headers });
  const { result, body } = await verifyRequest(request, SECRET, { now: NOW });
  expect(result.ok).toBe(true);
  expect(body).toBe(BODY);
});
