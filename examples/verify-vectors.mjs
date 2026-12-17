// SPDX-License-Identifier: Apache-2.0
//
// Try vrp-verify without a network, an account or a live node.
//
// Runs verifyOffer() on the signed offer test cases in test/vectors/.
// Each test case carries its own public key set, evaluation clock and expected
// result, so the output below is the same on every computer:
//
//   node examples/verify-vectors.mjs
//
// The script checks the signature and freshness only. Before an application
// quotes an offer, it also runs quoteChecks() as shown in the README.

import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { verifyOffer } from "../index.js";

const dir = fileURLToPath(new URL("../test/vectors/", import.meta.url));
let mismatches = 0;
let count = 0;

for (const file of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
  const vector = JSON.parse(readFileSync(dir + file, "utf8"));
  const result = verifyOffer({
    envelope: vector.input,
    jwks: vector.jwks,
    now: new Date(vector.clock),
  });
  const expected = vector.expected.verified
    ? vector.expected.fresh
      ? "verified"
      : "expired"
    : vector.expected.reason;
  const got = result.status === "verified" || result.status === "expired"
    ? result.status
    : result.code;
  count += 1;
  const same = got === expected;
  if (!same) mismatches += 1;
  console.log(`${same ? "ok  " : "FAIL"} ${file.padEnd(28)} ${got}`);
}

console.log(
  mismatches === 0
    ? `\nAll ${count} results match the expected results in the test cases.`
    : `\n${mismatches} result(s) differ from the expected results.`,
);
process.exitCode = mismatches === 0 ? 0 : 1;
