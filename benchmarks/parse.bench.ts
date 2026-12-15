import { test } from "vitest";

import type { JwsAlgorithm } from "../src/jwk.js";
import { parseProof } from "../src/verify.js";
import { freshJti, generateKeyPair, nowSeconds, signProof } from "../tests/helpers.js";

test("parseProof", async ({ bench }) => {
	const allowed = new Set<JwsAlgorithm>(["ES256"]);
	const proof = await signProof({
		alg: "ES256",
		keyPair: await generateKeyPair("ES256"),
		payload: {
			jti: freshJti(),
			htm: "POST",
			htu: "https://api.example.com/resource",
			iat: nowSeconds(),
		},
	});
	await bench("typical ES256 proof", () => {
		parseProof(proof, allowed);
	}).run();
});
