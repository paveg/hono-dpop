import { test } from "vitest";

import { type JwsAlgorithm, jwkThumbprint } from "../src/jwk.js";
import { exportPublicJwk, generateKeyPair } from "../tests/helpers.js";

const ALGORITHMS = [
	"ES256",
	"ES384",
	"ES512",
	"RS256",
	"PS256",
	"EdDSA",
] as const satisfies readonly JwsAlgorithm[];

test("jwkThumbprint", async ({ bench }) => {
	const runs = [];
	for (const alg of ALGORITHMS) {
		const jwk = await exportPublicJwk((await generateKeyPair(alg)).publicKey);
		runs.push(bench(alg, () => jwkThumbprint(jwk)));
	}
	await bench.compare(...runs);
});
