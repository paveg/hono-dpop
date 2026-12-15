import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";

import { base64urlDecode, base64urlEncode } from "../src/base64url.js";
import { dpop } from "../src/middleware.js";
import { durableObjectStore } from "../src/stores/durable-objects.js";
import { memoryNonceStore } from "../src/stores/memory.js";
import { redisStore } from "../src/stores/redis.js";
import type { DPoPNonceStore } from "../src/stores/types.js";
import type { DPoPEnv, DPoPOptions } from "../src/types.js";
import { exportPublicJwk, freshJti, generateKeyPair, signProof } from "./helpers.js";

// Regressions from the post-merge interrogate of PR #96: each case was a replay or a
// 500 that an adversary proved against the real code.

const URL_ = "http://localhost/r";
const IAT = 1_800_000_000;

const appWith = (opts: DPoPOptions) => {
	const app = new Hono<DPoPEnv>();
	app.use("/r", dpop(opts));
	app.post("/r", (c) => c.text("ok"));
	return app;
};

const send = async (app: Hono<DPoPEnv>, proof: string) =>
	(await app.request(URL_, { method: "POST", headers: { DPoP: proof } })).status;

const es256Proof = async (iat: number) =>
	signProof({
		alg: "ES256",
		keyPair: await generateKeyPair("ES256"),
		payload: { jti: freshJti(), htm: "POST", htu: URL_, iat },
	});

const sendThrice = async (app: Hono<DPoPEnv>, proof: string) => [
	await send(app, proof),
	await send(app, proof),
	await send(app, proof),
];

const doStorage = () => {
	const map = new Map<string, unknown>();
	return {
		get: async <T>(key: string) => map.get(key) as T | undefined,
		put: async (key: string, value: unknown) => {
			map.set(key, value);
		},
		delete: async (key: string) => map.delete(key),
		list: async <T>() => new Map(map) as Map<string, T>,
	};
};

const nxRedis = () => {
	const expiry = new Map<string, number>();
	return {
		async set(key: string, _value: string, opts?: { NX?: boolean; EX?: number }) {
			const exp = expiry.get(key);
			if (opts?.NX && exp !== undefined && Date.now() < exp) return null;
			expiry.set(key, Date.now() + (opts?.EX ?? 0) * 1000);
			return "OK";
		},
	};
};

afterEach(() => vi.useRealTimers());

describe("jti window covers the last accepted second", () => {
	const stores: [string, () => DPoPNonceStore][] = [
		["memory", () => memoryNonceStore()],
		["durable-objects", () => durableObjectStore({ storage: doStorage() })],
		["redis", () => redisStore({ client: nxRedis() })],
	];
	for (const [name, make] of stores) {
		for (const [iatTolerance, jtiTtl] of [
			[60, 30_000],
			[60, 60_000],
			[300, undefined],
		] as const) {
			it(`RW1 ${name}: tolerance ${iatTolerance}s, jtiTtl ${jtiTtl ?? "default"}`, async () => {
				vi.useFakeTimers({ toFake: ["Date"] });
				vi.setSystemTime((IAT + iatTolerance) * 1000 + 999);
				const app = appWith({ nonceStore: make(), iatTolerance, jtiTtl });
				expect(await sendThrice(app, await es256Proof(IAT))).toEqual([200, 401, 401]);
			});
		}
	}

	it("RW2 a proof first seen at the start of its last second is still refused at its end", async () => {
		vi.useFakeTimers({ toFake: ["Date"] });
		const app = appWith({ nonceStore: memoryNonceStore(), iatTolerance: 60, jtiTtl: 60_000 });
		const proof = await es256Proof(IAT);
		vi.setSystemTime((IAT + 60) * 1000 - 100);
		expect(await send(app, proof)).toBe(200);
		vi.setSystemTime((IAT + 60) * 1000 + 999);
		expect(await send(app, proof)).toBe(401);
	});
});

describe("the clock option reaches the replay cache", () => {
	for (const skew of [-600_000, 600_000]) {
		it(`RW3 memory: clock ${skew > 0 ? "ahead of" : "behind"} Date.now`, async () => {
			const clock = () => Date.now() + skew;
			const app = appWith({ nonceStore: memoryNonceStore(), clock });
			const proof = await es256Proof(Math.floor(clock() / 1000));
			expect(await sendThrice(app, proof)).toEqual([200, 401, 401]);
		});
	}

	it("RW4 redis: a clock behind Date.now does not turn every proof into a replay", async () => {
		const clock = () => Date.now() - 300_000;
		const app = appWith({ nonceStore: redisStore({ client: nxRedis() }), clock });
		const proof = await es256Proof(Math.floor(clock() / 1000));
		expect(await sendThrice(app, proof)).toEqual([200, 401, 401]);
	});
});

describe("memoryNonceStore never forgets a live jti", () => {
	it("RW5 a full store refuses new jtis instead of evicting a live one", async () => {
		const app = appWith({ nonceStore: memoryNonceStore({ maxSize: 3 }) });
		const now = Math.floor(Date.now() / 1000);
		const victim = await es256Proof(now);
		expect(await send(app, victim)).toBe(200);
		for (let i = 0; i < 2; i++) expect(await send(app, await es256Proof(now))).toBe(200);
		expect(await send(app, await es256Proof(now))).toBe(401);
		expect(await send(app, victim)).toBe(401);
	});
});

describe("RSA modulus size counts significant bits", () => {
	const padded = async (name: "RSASSA-PKCS1-v1_5" | "RSA-PSS", bits: number) => {
		const keyPair = (await crypto.subtle.generateKey(
			{
				name,
				modulusLength: bits,
				publicExponent: new Uint8Array([1, 0, 1]),
				hash: "SHA-256",
			},
			true,
			["sign", "verify"],
		)) as CryptoKeyPair;
		const jwk = (await exportPublicJwk(keyPair.publicKey)) as { n: string; e: string };
		const n = base64urlDecode(jwk.n);
		const wide = new Uint8Array(256);
		wide.set(n, 256 - n.length);
		return { keyPair, jwk: { kty: "RSA" as const, e: jwk.e, n: base64urlEncode(wide) } };
	};

	for (const [alg, name, bits] of [
		["RS256", "RSASSA-PKCS1-v1_5", 1024],
		["PS256", "RSA-PSS", 512],
		["PS512", "RSA-PSS", 512],
	] as const) {
		it(`RW6 ${alg}: a ${bits}-bit modulus padded with zero octets is a 401`, async () => {
			const { keyPair, jwk } = await padded(name, bits);
			// RS256 signs with the small key itself (a valid proof); PS* sign with an unrelated
			// key, since verify() used to throw on the tiny modulus before checking anything.
			const proof = await signProof({
				alg,
				keyPair: alg === "RS256" ? keyPair : await generateKeyPair(alg),
				jwk,
				payload: {
					jti: freshJti(),
					htm: "POST",
					htu: URL_,
					iat: Math.floor(Date.now() / 1000),
				},
			});
			const app = appWith({ nonceStore: memoryNonceStore() });
			const res = await app.request(URL_, { method: "POST", headers: { DPoP: proof } });
			expect(res.status).toBe(401);
			expect(await res.json()).toMatchObject({
				detail: "RSA jwk modulus must not have leading zero octets",
			});
		});
	}
});
