import { assertNonNegativeNumber } from "../options.js";
import type { DPoPNonceStore } from "./types.js";

const DEFAULT_KEY_PREFIX = "dpop:jti:";

/** node-redis: `set(key, value, { NX, EX })`. Also the shape of hand-written clients. */
export interface RedisClientLike {
	set(
		key: string,
		value: string,
		options?: { NX?: boolean; EX?: number },
	): Promise<string | null>;
}

/**
 * ioredis (Redis or Cluster). The store sends `SET key 1 EX ttl NX` through `call()`, because
 * ioredis's `set()` takes positional flags and would not read an options object.
 */
export interface IORedisClientLike {
	/** ioredis's generic command method; its presence tells ioredis apart from the others. */
	call(command: string, ...args: (string | number)[]): Promise<unknown>;
}

/** @upstash/redis: lowercase `set(key, value, { nx, ex })`. */
export interface UpstashRedisClientLike {
	set(key: string, value: string, options: { nx: true; ex: number }): Promise<unknown>;
}

/** A client from ioredis, node-redis or @upstash/redis, passed as is. */
export type RedisStoreClient = RedisClientLike | IORedisClientLike | UpstashRedisClientLike;

export interface RedisStoreOptions {
	/** A node-redis client, or a hand-written one. See the `redisStore` overloads for the others. */
	client: RedisClientLike;
	/**
	 * Optional ceiling in seconds on each entry's TTL. By default the entry lives exactly until
	 * the `expiresAt` the middleware passes. A ceiling shorter than the proof's acceptance
	 * window (`iatTolerance`) lets a proof be replayed once its entry is gone.
	 */
	ttl?: number;
	/** Key prefix to namespace replay-cache entries (default: "dpop:jti:"). */
	keyPrefix?: string;
}

/** Options that take any supported client: ioredis, node-redis or @upstash/redis. */
export type RedisStoreClientOptions = Omit<RedisStoreOptions, "client"> & {
	client: RedisStoreClient;
};

/** Builds the one `SET key 1 EX ttl NX` call the store needs, for the given client. */
function setIfAbsent(client: RedisStoreClient): (key: string, ttl: number) => Promise<boolean> {
	if ("call" in client) {
		return async (key, ttl) => (await client.call("SET", key, "1", "EX", ttl, "NX")) === "OK";
	}
	// node-redis reads NX/EX and @upstash/redis reads nx/ex; each ignores the other's keys.
	// Sending only one spelling would make the other client drop NX and overwrite the key,
	// which turns every replay into a fresh proof.
	const set = client.set as (key: string, value: string, options: object) => Promise<unknown>;
	return async (key, ttl) =>
		(await set.call(client, key, "1", { NX: true, EX: ttl, nx: true, ex: ttl })) === "OK";
}

/**
 * Redis-backed replay cache. Uses `SET key 1 NX EX <ttl>` for atomic insert-if-absent —
 * a single round-trip whose semantics match RFC 9449 §11.1: exactly one concurrent caller
 * sees `OK` (return true), the rest get `null` (return false).
 *
 * The TTL is `expiresAt - now` (capped by `ttl` when given), so Redis removes the entry once
 * the proof's freshness window closes. `purge()` is therefore a no-op returning 0.
 */
// Two overloads: RedisStoreOptions first, so a client written inline keeps its parameter types.
export function redisStore(options: RedisStoreOptions): DPoPNonceStore;
export function redisStore(options: RedisStoreClientOptions): DPoPNonceStore;
export function redisStore(options: RedisStoreClientOptions): DPoPNonceStore {
	const { client, ttl, keyPrefix = DEFAULT_KEY_PREFIX } = options;
	if (ttl !== undefined) assertNonNegativeNumber("ttl", ttl);
	const set = setIfAbsent(client);

	return {
		async check(jti, expiresAt) {
			const remainingSeconds = Math.ceil((expiresAt - Date.now()) / 1000);
			if (remainingSeconds <= 0) return false;
			const ex = ttl === undefined ? remainingSeconds : Math.min(ttl, remainingSeconds);
			return set(`${keyPrefix}${jti}`, ex);
		},

		async purge() {
			// Redis handles expiration automatically via EX — no manual purge needed
			return 0;
		},
	};
}
