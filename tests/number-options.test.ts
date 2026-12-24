import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";

import { dpop } from "../src/middleware.js";
import { kvStore } from "../src/stores/cloudflare-kv.js";
import { durableObjectStore } from "../src/stores/durable-objects.js";
import { memoryNonceProvider } from "../src/stores/memory-nonce-provider.js";
import { memoryNonceStore } from "../src/stores/memory.js";
import { redisStore } from "../src/stores/redis.js";
import type { DPoPNonceStore } from "../src/stores/types.js";
import type { DPoPEnv, DPoPOptions } from "../src/types.js";
import { freshJti, generateKeyPair, nowSeconds, signProof } from "./helpers.js";

// Every comparison with NaN is false. A NaN setting, such as Number() of an unset environment
// variable, used to turn the check it configures off without an error.

const URL_ = "http://localhost/r";
const DAY = 86_400;

const appWith = (opts: Partial<DPoPOptions> = {}) => {
	const app = new Hono<DPoPEnv>();
	app.use("/r", dpop({ nonceStore: memoryNonceStore(), ...opts }));
	app.post("/r", (c) => c.text("ok"));
	return app;
};

const send = async (app: Hono<DPoPEnv>, proof: string) =>
	(await app.request(URL_, { method: "POST", headers: { DPoP: proof } })).status;

const proofAt = async (iat: number) =>
	signProof({
		alg: "ES256",
		keyPair: await generateKeyPair("ES256"),
		payload: { jti: freshJti(), htm: "POST", htu: URL_, iat },
	});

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

const middlewareOption = (name: string) => (value: unknown) =>
	dpop({ nonceStore: memoryNonceStore(), [name]: value });

const NUMBER_OPTIONS: Record<string, (value: unknown) => unknown> = {
	iatTolerance: middlewareOption("iatTolerance"),
	jtiTtl: middlewareOption("jtiTtl"),
	maxProofSize: middlewareOption("maxProofSize"),
	maxAccessTokenSize: middlewareOption("maxAccessTokenSize"),
	maxSize: (value) => memoryNonceStore({ maxSize: value as number }),
	sweepInterval: (value) => memoryNonceStore({ sweepInterval: value as number }),
	rotateAfter: (value) => memoryNonceProvider({ rotateAfter: value as number }),
	ttl: (value) => redisStore({ client: { set: async () => "OK" }, ttl: value as number }),
	raceWindowMs: (value) =>
		kvStore({
			namespace: { get: async () => null, put: async () => {} },
			raceWindowMs: value as number,
		}),
	defaultTtl: (value) =>
		durableObjectStore({ storage: doStorage(), defaultTtl: value as number }),
};

const INVALID: [string, unknown][] = [
	["NaN", Number.NaN],
	["-1", -1],
	["-Infinity", Number.NEGATIVE_INFINITY],
	["60", "60"],
	["", ""],
	["[object Object]", {}],
	["60", 60n],
	["true", true],
];

afterEach(() => vi.useRealTimers());

describe("number options are checked when they are created", () => {
	for (const [name, create] of Object.entries(NUMBER_OPTIONS)) {
		for (const [shown, value] of INVALID) {
			it(`NO1 ${name}: ${typeof value} ${JSON.stringify(shown)} throws`, () => {
				expect(() => create(value)).toThrow(
					new TypeError(`${name} must be a non-negative number, got ${shown}`),
				);
			});
		}

		it(`NO2 ${name}: 0, a positive number, Infinity and undefined are accepted`, () => {
			for (const value of [0, 0.5, 60, Number.POSITIVE_INFINITY, undefined]) {
				expect(() => create(value)).not.toThrow();
			}
		});
	}
});

describe("a clock that returns NaN refuses the proof", () => {
	const stores: [string, () => DPoPNonceStore][] = [
		["memory", () => memoryNonceStore()],
		["durable-objects", () => durableObjectStore({ storage: doStorage() })],
	];
	for (const [name, make] of stores) {
		for (const allowFutureIat of [false, true]) {
			it(`NO3 ${name}, allowFutureIat ${allowFutureIat}: fresh and day-old proofs are 401`, async () => {
				const app = appWith({
					nonceStore: make(),
					clock: () => Number.NaN,
					allowFutureIat,
				});
				for (const iat of [nowSeconds(), nowSeconds() - DAY]) {
					const proof = await proofAt(iat);
					expect(await send(app, proof)).toBe(401);
					expect(await send(app, proof)).toBe(401);
				}
			});
		}
	}

	it("NO4 a clock that breaks after the freshness check does not reopen replay", async () => {
		let reads = 0;
		// The first read of each request works; any later one returns NaN.
		const app = appWith({ clock: () => (reads++ === 0 ? Date.now() : Number.NaN) });
		const proof = await proofAt(nowSeconds());
		expect(await send(app, proof)).toBe(200);
		reads = 0;
		expect(await send(app, proof)).toBe(401);
	});
});

describe("valid settings behave as before", () => {
	const settings: [string, Partial<DPoPOptions>][] = [
		["defaults", {}],
		["iatTolerance 60, jtiTtl 300000", { iatTolerance: 60, jtiTtl: 300_000 }],
		["iatTolerance 0", { iatTolerance: 0 }],
		["jtiTtl 0", { jtiTtl: 0 }],
		["jtiTtl Infinity", { jtiTtl: Number.POSITIVE_INFINITY }],
	];
	for (const [name, opts] of settings) {
		it(`NO5 ${name}: a fresh proof passes once, a day-old one never`, async () => {
			vi.useFakeTimers({ toFake: ["Date"] });
			const app = appWith(opts);
			const proof = await proofAt(nowSeconds());
			expect([await send(app, proof), await send(app, proof)]).toEqual([200, 401]);
			expect(await send(app, await proofAt(nowSeconds() - DAY))).toBe(401);
		});
	}

	it("NO6 iatTolerance Infinity turns the freshness check off, and a proof still passes once", async () => {
		const app = appWith({ iatTolerance: Number.POSITIVE_INFINITY });
		const old = await proofAt(nowSeconds() - DAY);
		expect([await send(app, old), await send(app, old)]).toEqual([200, 401]);
	});
});
