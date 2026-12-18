// Compact-JWS verification for VRP, using only the Node standard library.
//
// This is a pure Ed25519 (EdDSA) signature check over the exact received
// `header.payload` bytes. There is deliberately:
//   - no canonicalization    (the signature is verified over the bytes as sent)
//   - no network access       (the caller supplies the JWKS document)
//   - no clock                (freshness is an offer-level concern; see offer.js)
//   - no third-party crypto   (node:crypto Ed25519 only)
//
// The algorithm is pinned to Ed25519 under its two registered names, `Ed25519`
// and `EdDSA`: a JWS declaring any other `alg` is rejected
// as a downgrade attempt rather than trusted.
//
// Reason codes use the same vocabulary as the reference verifier behind the
// published VRP conformance vectors (examples/conformance/offer/ in the
// vrp-spec repository), and this verifier's outcome matches every committed
// vector's expected block (verified/reason/fresh) — see the conformance-parity
// tests. Where this implementation is more defensive than the reference (it
// tolerates a null/shapeless JWKS document and catches a throwing crypto
// verify), the extra paths still return codes from the same vocabulary.

import { createPublicKey, verify } from "node:crypto";
import { Reason } from "./status.js";
import { SIGNATURE_ALGS } from "./version.js";

function b64urlToBuf(s) {
  return Buffer.from(String(s), "base64url");
}

// RFC 7515 §4.1.11: `crit` lists extension Header Parameters the recipient
// MUST understand and support; if any listed extension is not understood and
// supported, the JWS is invalid. This verifier understands no extension, so
// the list below is empty and any listed extension is refused. A malformed
// `crit` (not a non-empty array of unique strings, a name defined by RFC 7515
// or RFC 7518 for JWS, or a name absent from the header) is refused as well,
// as §4.1.11 allows a recipient to do. A header without `crit` is unaffected,
// and an extension that is present but not listed in `crit` is ignored, as
// before. (Local correction 2026-12-09, unpublished.)
export const UNDERSTOOD_CRIT_EXTENSIONS = Object.freeze([]);
const JWS_DEFINED_HEADER_NAMES = Object.freeze([
  "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
]);

/** Returns null when `crit` is absent or acceptable, otherwise why not. */
export function critProblem(header) {
  if (header === null || typeof header !== "object" || !Object.prototype.hasOwnProperty.call(header, "crit")) return null;
  const crit = header.crit;
  if (!Array.isArray(crit) || crit.length === 0) return "crit is not a non-empty array";
  const seen = new Set();
  for (const name of crit) {
    if (typeof name !== "string") return "crit lists a non-string";
    if (seen.has(name)) return `crit lists ${name} twice`;
    seen.add(name);
    if (JWS_DEFINED_HEADER_NAMES.includes(name)) return `crit lists ${name}, a name RFC 7515 defines`;
    if (!Object.prototype.hasOwnProperty.call(header, name)) return `crit lists ${name}, absent from the header`;
    if (!UNDERSTOOD_CRIT_EXTENSIONS.includes(name)) return `crit lists ${name}, an extension this verifier does not understand`;
  }
  return null;
}

/**
 * Verify a compact JWS against a JWKS document, resolving the verification key
 * by the protected-header `kid`.
 *
 * @param {string} compactJws  a `header.payload.signature` compact JWS
 * @param {{ keys?: Array<object> }} jwksDoc  a JWKS document
 * @returns {{ valid: boolean, reason: string|null, header?: object, payload?: object }}
 *          On success: `{ valid: true, reason: null, header, payload }`.
 *          On failure: `{ valid: false, reason, header? }` where `reason` is a
 *          code from `Reason`.
 */
export function verifyCompactJws(compactJws, jwksDoc) {
  const parts = String(compactJws).split(".");
  if (parts.length !== 3) return { valid: false, reason: Reason.MALFORMED_JWS };
  const [b64h, b64p, b64s] = parts;

  let header;
  try {
    header = JSON.parse(b64urlToBuf(b64h).toString("utf8"));
  } catch {
    return { valid: false, reason: Reason.MALFORMED_HEADER };
  }
  // 1.0 §3, §5 (ADR 0017): `Ed25519` and `EdDSA` name the same operation; the
  // name is read from this signed header and compared as written. Any other
  // name is refused before any cryptographic check.
  if (!SIGNATURE_ALGS.includes(header.alg)) {
    return { valid: false, reason: Reason.UNEXPECTED_ALG, header };
  }
  // RFC 7515 §4.1.11 (see critProblem above): checked before any key is used.
  if (critProblem(header) !== null) {
    return { valid: false, reason: Reason.UNSUPPORTED_CRIT, header };
  }

  const keys = (jwksDoc && Array.isArray(jwksDoc.keys)) ? jwksDoc.keys : [];
  const jwk = keys.find((k) => k && k.kid === header.kid);
  if (!jwk) return { valid: false, reason: Reason.KID_NOT_IN_JWKS, header };
  if (jwk.crv !== "Ed25519" || jwk.kty !== "OKP") {
    return { valid: false, reason: Reason.UNSUPPORTED_KEY, header };
  }
  // §3 and the JWKS schema: a VRP signing key names its `alg`, `Ed25519` or
  // `EdDSA` (1.0 candidate; v0.1 knows `EdDSA` only). A key that is
  // OKP/Ed25519 but labelled with another algorithm, or with none, is not a
  // key VRP signs with: it is refused here rather than used because its curve
  // happens to fit. The name is compared as written (RFC 7515 §4.1.1:
  // case-sensitive).
  if (!SIGNATURE_ALGS.includes(jwk.alg)) {
    return { valid: false, reason: Reason.UNSUPPORTED_KEY, header };
  }

  let key;
  try {
    key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, format: "jwk" });
  } catch {
    return { valid: false, reason: Reason.UNSUPPORTED_KEY, header };
  }

  let ok;
  try {
    ok = verify(null, Buffer.from(`${b64h}.${b64p}`), key, b64urlToBuf(b64s));
  } catch {
    // A structurally impossible signature (e.g. wrong length) is a mismatch,
    // never a thrown error to the caller.
    return { valid: false, reason: Reason.SIGNATURE_MISMATCH, header };
  }
  if (!ok) return { valid: false, reason: Reason.SIGNATURE_MISMATCH, header };

  let payload;
  try {
    payload = JSON.parse(b64urlToBuf(b64p).toString("utf8"));
  } catch {
    return { valid: false, reason: Reason.MALFORMED_PAYLOAD, header };
  }
  return { valid: true, reason: null, header, payload };
}
