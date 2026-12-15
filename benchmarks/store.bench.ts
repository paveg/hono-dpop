import { test } from "vitest";
import { memoryNonceStore } from "../src/stores/memory.js";

const TTL_MS = 5 * 60_000;
const PRELOAD = 10_000;

test("memoryNonceStore.check", async ({ bench }) => {
	const cold = memoryNonceStore();
	const warm = memoryNonceStore();
	const preloadExpiresAt = Date.now() + TTL_MS;
	for (let i = 0; i < PRELOAD; i++) await warm.check(`preload-${i}`, preloadExpiresAt);

	let coldCounter = 0;
	let warmCounter = 0;
	await bench.compare(
		bench("cold (empty store)", () => cold.check(`cold-${coldCounter++}`, Date.now() + TTL_MS)),
		bench("warm (10k pre-populated)", () =>
			warm.check(`warm-${warmCounter++}`, Date.now() + TTL_MS),
		),
	);
});
