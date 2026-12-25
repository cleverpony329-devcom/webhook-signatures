# webhook-signatures

Sign webhooks when you send them, and check them when you receive them. Written in TypeScript with no runtime dependencies.

Anyone who learns your webhook address can send requests to it. A signature proves that a request came from someone with the shared secret, wasn't changed, and is recent.

## Install

Requires Node.js 22 or later.

```bash
npm install github:cleverpony329-devcom/webhook-signatures
```

## Receive a webhook

In a Next.js route handler:

```ts
import { verifyRequest } from "webhook-signatures";

export async function POST(request: Request) {
  const { result, body } = await verifyRequest(request, process.env.WEBHOOK_SECRET ?? "");
  if (!result.ok) {
    console.warn("Webhook rejected:", result.reason);
    return new Response("Invalid signature", { status: 401 });
  }
  const event = JSON.parse(body);
  // ...
  return new Response(null, { status: 204 });
}
```

In other frameworks, call `verify(rawBody, header, secret)`. **Use the raw body.** If a framework has already parsed the JSON, turning it back into text can change it and break the signature.

## Send a webhook

```ts
import { HEADER, sign } from "webhook-signatures";

const body = JSON.stringify({ event: "order.paid", id: 42 });
await fetch(url, {
  method: "POST",
  body,
  headers: { "content-type": "application/json", [HEADER]: sign(body, secret) },
});
```

Create a secret with `openssl rand -hex 32`. Secrets under 24 characters are refused, which also catches a missing environment variable.

## Replace a secret without downtime

Both functions accept a list. Receivers accept the old and new secrets for a while, senders switch over, and then you remove the old one.

## Format

```text
webhook-signature: t=1800000000,v1=<hex HMAC-SHA256 of "{t}.{body}">
```

The timestamp is part of the signed data, so it can't be changed. Requests more than 5 minutes from the current time are rejected; adjust this with `toleranceSeconds`.

## Limitations

- **A request can be repeated within those 5 minutes.** Put a unique id in each event and ignore ids you've already handled.
- This is its own format. It doesn't verify webhooks from Stripe, GitHub or others, which each use their own.
- It uses Node's `crypto` module, so it doesn't run in browsers.

## Development

```bash
npm ci
npm test && npm run typecheck && npm run build
```

## License

MIT
