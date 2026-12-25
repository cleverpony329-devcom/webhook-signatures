import { createHmac, timingSafeEqual } from "node:crypto";

export const HEADER = "webhook-signature";

/** Why a webhook was rejected. Log it, but don't send it to the caller. */
export type Reason = "missing" | "malformed" | "expired" | "mismatch";

export type Result = { ok: true; timestamp: number } | { ok: false; reason: Reason };

export interface VerifyOptions {
  /** How far the timestamp may be from now, in seconds. Default: 300. */
  toleranceSeconds?: number;
  /** Current time in milliseconds. For tests. */
  now?: number;
}

const MIN_SECRET_LENGTH = 24;

function toList(secrets: string | readonly string[]): readonly string[] {
  const list = typeof secrets === "string" ? [secrets] : secrets;
  // An empty secret would let anyone create valid signatures.
  if (list.length === 0 || list.some((secret) => secret.length < MIN_SECRET_LENGTH)) {
    throw new Error(`Webhook secrets need at least ${MIN_SECRET_LENGTH} characters`);
  }
  return list;
}

function digest(secret: string, timestamp: number, body: string | Uint8Array): Buffer {
  return createHmac("sha256", secret).update(`${timestamp}.`).update(body).digest();
}

/**
 * Create the signature header for a request body.
 * Pass two secrets while replacing one, so receivers can use either.
 */
export function sign(
  body: string | Uint8Array,
  secrets: string | readonly string[],
  now: number = Date.now(),
): string {
  const timestamp = Math.floor(now / 1000);
  const signatures = toList(secrets).map(
    (secret) => `v1=${digest(secret, timestamp, body).toString("hex")}`,
  );
  return [`t=${timestamp}`, ...signatures].join(",");
}

/** Check a signature. The body must be the exact bytes received, before any JSON parsing. */
export function verify(
  body: string | Uint8Array,
  header: string | null | undefined,
  secrets: string | readonly string[],
  { toleranceSeconds = 300, now = Date.now() }: VerifyOptions = {},
): Result {
  const accepted = toList(secrets);
  if (!header) return { ok: false, reason: "missing" };
  if (header.length > 1000) return { ok: false, reason: "malformed" };

  const times: string[] = [];
  const signatures: Buffer[] = [];
  for (const part of header.split(",")) {
    const [name, value = ""] = part.trim().split("=", 2);
    if (name === "t") times.push(value);
    // Unknown names are skipped, so a future "v2" can be added next to "v1".
    if (name === "v1" && /^[0-9a-f]{64}$/.test(value)) signatures.push(Buffer.from(value, "hex"));
  }
  const [time] = times;
  if (times.length !== 1 || !time || !/^\d{1,12}$/.test(time) || signatures.length === 0) {
    return { ok: false, reason: "malformed" };
  }

  const timestamp = Number(time);
  const matches = accepted.some((secret) => {
    const expected = digest(secret, timestamp, body);
    return signatures.some((signature) => timingSafeEqual(signature, expected));
  });
  if (!matches) return { ok: false, reason: "mismatch" };
  if (Math.abs(now / 1000 - timestamp) > toleranceSeconds) return { ok: false, reason: "expired" };
  return { ok: true, timestamp };
}

/** Verify a Fetch API request, as used by Next.js route handlers, and return its raw body. */
export async function verifyRequest(
  request: Request,
  secrets: string | readonly string[],
  options?: VerifyOptions,
): Promise<{ result: Result; body: string }> {
  const bytes = new Uint8Array(await request.arrayBuffer());
  const result = verify(bytes, request.headers.get(HEADER), secrets, options);
  return { result, body: new TextDecoder().decode(bytes) };
}
