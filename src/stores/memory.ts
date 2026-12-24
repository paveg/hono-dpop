import { assertNonNegativeNumber } from "../options.js";
import type { DPoPNonceStore } from "./types.js";

export interface MemoryNonceStoreOptions {
	/**
	 * Maximum entries. Default: 100_000. When every entry is still live, new jtis are
	 * refused (the request gets a `jti_replay` 401) rather than a live one forgotten,
	 * which would reopen replay. Size it above your peak QPS × jtiTtl.
	 */
	maxSize?: number;
	/** Minimum interval between background sweeps, in milliseconds (default: 60_000). */
	sweepInterval?: number;
}

export interface MemoryNonceStore extends DPoPNonceStore {
	/** Number of entries currently held (including expired but not yet swept). */
	readonly size: number;
}

const DEFAULT_SWEEP_INTERVAL = 60_000;
const DEFAULT_MAX_SIZE = 100_000;

export function memoryNonceStore(options: MemoryNonceStoreOptions = {}): MemoryNonceStore {
	const maxSize = options.maxSize ?? DEFAULT_MAX_SIZE;
	const sweepInterval = options.sweepInterval ?? DEFAULT_SWEEP_INTERVAL;
	assertNonNegativeNumber("maxSize", maxSize);
	assertNonNegativeNumber("sweepInterval", sweepInterval);
	const map = new Map<string, number>();
	let lastSweep = Number.NEGATIVE_INFINITY;

	const sweepIfDue = (now: number): void => {
		if (now - lastSweep < sweepInterval) return;
		lastSweep = now;
		for (const [jti, exp] of map) {
			if (exp <= now) map.delete(jti);
		}
	};

	return {
		get size() {
			return map.size;
		},

		async check(jti, expiresAt) {
			const now = Date.now();
			sweepIfDue(now);

			const existingExp = map.get(jti);
			if (existingExp !== undefined && existingExp > now) {
				return false;
			}
			if (map.size >= maxSize) {
				// Full: drop what has expired, and if every entry is still live, refuse the
				// new jti. Evicting a live one would let its proof be replayed.
				lastSweep = Number.NEGATIVE_INFINITY;
				sweepIfDue(now);
				if (map.size >= maxSize) return false;
			}
			map.set(jti, expiresAt);
			return true;
		},

		async purge() {
			const now = Date.now();
			let count = 0;
			for (const [jti, exp] of map) {
				if (exp <= now) {
					map.delete(jti);
					count++;
				}
			}
			lastSweep = now;
			return count;
		},
	};
}
