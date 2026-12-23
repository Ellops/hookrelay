// Receive hookrelay webhooks and check their signatures (Node standard library only).
//
//     HOOKRELAY_SECRET=whsec_... node receiver.mjs [port]

import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

const TOLERANCE_SECS = 300;
const MAX_BODY_BYTES = 2 * 1024 * 1024;

/**
 * True if `header` (X-HookRelay-Signature) signs `body` with `secret` and is recent.
 *
 * `body` must be the raw Buffer received. Parsing the JSON and writing it out again
 * changes spaces or key order, and then the signature no longer matches. In Express, use
 * `express.raw({ type: "application/json" })` on this route.
 */
export function verify(secret, header, body, now, tolerance = TOLERANCE_SECS) {
  let timestamp;
  const signatures = [];
  for (const part of header.split(",")) {
    const [, name, value] = part.trim().match(/^([^=]*)=(.*)$/) ?? [];
    if (name === "t") timestamp = value;
    else if (name === "v1") signatures.push(value);
  }
  if (timestamp === undefined || !/^[0-9]{1,12}$/.test(timestamp)) return false;
  // Too old: someone may be sending a recorded request again.
  if (Math.abs(now - Number(timestamp)) > tolerance) return false;
  const expected = createHmac("sha256", secret).update(`${timestamp}.`).update(body).digest();
  // While a secret is being rotated there are two v1 values, and one match is enough.
  // The pattern also fixes the length: timingSafeEqual throws if the lengths differ.
  return signatures.some(
    (s) => /^[0-9a-f]{64}$/.test(s) && timingSafeEqual(expected, Buffer.from(s, "hex")),
  );
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function serve(secret, port) {
  createServer(async (req, res) => {
    try {
      const body = await readBody(req);
      if (body === null) return res.writeHead(413, { connection: "close" }).end();
      const header = req.headers["x-hookrelay-signature"] ?? "";
      if (!verify(secret, header, body, Date.now() / 1000)) return res.writeHead(401).end();
      // A delivery can arrive twice: remember this id and skip the ones already handled.
      console.log("verified", req.headers["x-hookrelay-delivery-id"], body.toString());
      res.writeHead(204).end();
    } catch {
      res.destroy(); // the sender went away before the body was complete
    }
  }).listen(port, "127.0.0.1", () => console.log(`listening on http://127.0.0.1:${port}`));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const secret = process.env.HOOKRELAY_SECRET;
  if (!secret) {
    console.error("set HOOKRELAY_SECRET to the endpoint's signing_secret");
    process.exit(1);
  }
  serve(secret, Number(process.argv[2] ?? 9999));
}
