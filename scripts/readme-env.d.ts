// Globals that README and docs/guide.md examples use without declaring them.
// scripts/check-readme.mjs type-checks every example against src/ with these in scope.
declare const app: import("hono").Hono<import("hono-dpop").DPoPEnv>;
declare const process: { env: Record<string, string> };

// Cloudflare Workers bindings (@cloudflare/workers-types is not a dependency here)
declare const env: {
	NONCE_KV: import("hono-dpop").KVNamespaceLike;
	DB: import("hono-dpop").D1DatabaseLike;
};
declare const ctx: { storage: import("hono-dpop").DurableObjectStorageLike };

// Stand-ins for the caller's own code in examples.
declare function verifyMyAccessToken(
	authorization: string | undefined,
): Promise<{ cnf?: { jkt?: string } }>;
declare const mySharedStore: {
	insertIfAbsent(jti: string, expiresAt: number): Promise<boolean>;
	currentNonce(): Promise<string>;
	isRecentNonce(nonce: string): Promise<boolean>;
};
