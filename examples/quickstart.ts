// A resource server and a DPoP client in one file, run end to end without a network.
// Run it: pnpm build && node examples/quickstart.ts (Node.js 22.18 or later strips the types).
// CI runs it after every build, and `pnpm check:readme` type-checks it.
import { Hono } from "hono";
import { assertJktBinding, type DPoPEnv, dpop, memoryNonceProvider } from "hono-dpop";
import { memoryNonceStore } from "hono-dpop/stores/memory";

// --- Server ------------------------------------------------------------------------------------

const app = new Hono<DPoPEnv>();

app.use(
	"/api/*",
	dpop({
		nonceStore: memoryNonceStore(),
		nonceProvider: memoryNonceProvider(),
		requireAccessToken: true,
	}),
);

app.get("/api/me", (c) => {
	const proof = c.get("dpop");
	if (!proof) throw new Error("dpop() always sets the proof before the handler runs");
	// A real server verifies the access token first; this one trusts a fixed claim set.
	assertJktBinding({ cnf: { jkt: boundJkt } }, proof.jkt);
	return c.json({ hello: "DPoP", jkt: proof.jkt });
});

// --- Client ------------------------------------------------------------------------------------

const encoder = new TextEncoder();
const b64url = (bytes: Uint8Array): string =>
	btoa(String.fromCharCode(...bytes))
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
const sha256 = async (text: string): Promise<string> =>
	b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(text))));

// The client's key pair. In a browser keep the private key non-extractable (IndexedDB).
const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
	"sign",
	"verify",
]);
const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", keys.publicKey);
const jwk = { kty, crv, x, y };
// RFC 7638 thumbprint: what the authorization server puts in the token's cnf.jkt.
const boundJkt = await sha256(JSON.stringify({ crv, kty, x, y }));
const accessToken = "token-issued-for-this-key";

const makeProof = async (method: string, url: string, nonce?: string): Promise<string> => {
	const header = { typ: "dpop+jwt", alg: "ES256", jwk };
	const payload = {
		jti: crypto.randomUUID(),
		htm: method,
		htu: url,
		iat: Math.floor(Date.now() / 1000),
		ath: await sha256(accessToken),
		...(nonce ? { nonce } : {}),
	};
	const input = `${b64url(encoder.encode(JSON.stringify(header)))}.${b64url(encoder.encode(JSON.stringify(payload)))}`;
	const signature = await crypto.subtle.sign(
		{ name: "ECDSA", hash: "SHA-256" },
		keys.privateKey,
		encoder.encode(input),
	);
	return `${input}.${b64url(new Uint8Array(signature))}`;
};

const url = "https://api.example.com/api/me";
const call = (proof: string) =>
	app.request(url, { headers: { DPoP: proof, Authorization: `DPoP ${accessToken}` } });

// 1. The first proof has no nonce, so the server answers with a challenge.
const challenge = await call(await makeProof("GET", url));
const nonce = challenge.headers.get("DPoP-Nonce") ?? "";
console.log(challenge.status, challenge.headers.get("WWW-Authenticate"));

// 2. Sign again with the server's nonce.
const proof = await makeProof("GET", url, nonce);
const ok = await call(proof);
console.log(ok.status, await ok.json());

// 3. Sending the same proof again is a replay.
const replay = await call(proof);
console.log(replay.status, ((await replay.json()) as { code: string }).code);

if (challenge.status !== 401 || ok.status !== 200 || replay.status !== 401) {
	throw new Error("quickstart: unexpected status");
}
