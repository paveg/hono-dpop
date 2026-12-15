import { test } from "vitest";

import type { JwsAlgorithm } from "../src/jwk.js";
import { parseProof, verifyProofSignature } from "../src/verify.js";
import { freshJti, generateKeyPair, nowSeconds, signProof } from "../tests/helpers.js";

const ALGORITHMS = [
	"ES256",
	"ES384",
	"ES512",
	"RS256",
	"PS256",
	"EdDSA",
] as const satisfies readonly JwsAlgorithm[];

test("verifyProofSignature", async ({ bench }) => {
	const allowed = new Set<JwsAlgorithm>(ALGORITHMS);
	const runs = [];
	for (const alg of ALGORITHMS) {
		const jwt = await signProof({
			alg,
			keyPair: await generateKeyPair(alg),
			payload: {
				jti: freshJti(),
				htm: "POST",
				htu: "https://api.example.com/resource",
				iat: nowSeconds(),
			},
		});
		const parsed = parseProof(jwt, allowed);
		runs.push(bench(alg, () => verifyProofSignature(parsed)));
	}
	await bench.compare(...runs);
});
