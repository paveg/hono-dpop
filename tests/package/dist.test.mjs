// Needs `pnpm build`. Loads the published entry points (CJS and ESM) by package name and runs a
// real request through each, so a packaging mistake (a missing export, a broken subpath, a
// CJS/ESM mismatch) fails here even when the vitest suite, which imports src, passes.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, test } from "node:test";

import { Hono } from "hono";

const require = createRequire(import.meta.url);
const loaders = {
	cjs: async (subpath) => require(`hono-dpop${subpath}`),
	esm: async (subpath) => import(`hono-dpop${subpath}`),
};

const STORES = [
	["/stores/memory", "memoryNonceStore"],
	["/stores/redis", "redisStore"],
	["/stores/cloudflare-kv", "kvStore"],
	["/stores/cloudflare-d1", "d1Store"],
	["/stores/durable-objects", "durableObjectStore"],
];

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

async function signProof(url, method) {
	const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
		"sign",
		"verify",
	]);
	const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", keys.publicKey);
	const header = b64url(
		JSON.stringify({ typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } }),
	);
	const payload = b64url(
		JSON.stringify({
			jti: crypto.randomUUID(),
			htm: method,
			htu: url,
			iat: Math.floor(Date.now() / 1000),
		}),
	);
	const signature = await crypto.subtle.sign(
		{ name: "ECDSA", hash: "SHA-256" },
		keys.privateKey,
		new TextEncoder().encode(`${header}.${payload}`),
	);
	return `${header}.${payload}.${b64url(new Uint8Array(signature))}`;
}

for (const [format, load] of Object.entries(loaders)) {
	describe(`P1 ${format}: the built package`, () => {
		test("exports a store factory from every store subpath", async () => {
			for (const [subpath, name] of STORES) {
				assert.equal(typeof (await load(subpath))[name], "function", `${subpath} ${name}`);
			}
		});

		test("accepts a proof once, then answers the replay with 401 JTI_REPLAY", async () => {
			const { dpop } = await load("");
			const { memoryNonceStore } = await load("/stores/memory");
			const app = new Hono();
			app.use("/api/*", dpop({ nonceStore: memoryNonceStore() }));
			app.get("/api/me", (c) => c.json({ jkt: c.get("dpop").jkt }));
			const url = "https://example.com/api/me";
			const proof = await signProof(url, "GET");

			const ok = await app.request(url, { headers: { DPoP: proof } });
			assert.equal(ok.status, 200);
			assert.equal(typeof (await ok.json()).jkt, "string");

			const replay = await app.request(url, { headers: { DPoP: proof } });
			assert.equal(replay.status, 401);
			assert.equal(
				replay.headers.get("Content-Type"),
				"application/problem+json; charset=utf-8",
			);
			assert.equal((await replay.json()).code, "JTI_REPLAY");
		});

		test("assertJktBinding thrown in a route answers 401 through Hono's default handler", async () => {
			const { dpop, assertJktBinding } = await load("");
			const { memoryNonceStore } = await load("/stores/memory");
			const app = new Hono();
			app.use("/api/*", dpop({ nonceStore: memoryNonceStore() }));
			app.get("/api/me", (c) => {
				assertJktBinding({ cnf: { jkt: "another-key" } }, c.get("dpop").jkt);
				return c.text("ok");
			});
			const url = "https://example.com/api/me";
			const res = await app.request(url, { headers: { DPoP: await signProof(url, "GET") } });
			assert.equal(res.status, 401);
			assert.match(res.headers.get("WWW-Authenticate"), /^DPoP error="invalid_dpop_proof"/);
		});
	});
}
