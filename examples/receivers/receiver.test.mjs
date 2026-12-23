// Checks receiver.mjs against vectors.json: node --test examples/receivers/receiver.test.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { verify } from "./receiver.mjs";

const vectors = JSON.parse(readFileSync(new URL("vectors.json", import.meta.url), "utf8"));

assert.ok(vectors.cases.length > 10);
for (const { name, header, body, valid } of vectors.cases) {
  test(name, () => {
    assert.equal(verify(vectors.secret, header, Buffer.from(body), vectors.now), valid);
  });
}
