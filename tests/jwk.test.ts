import { describe, expect, it } from "vitest";

import { base64urlEncode } from "../src/base64url.js";
import {
	assertAlgMatchesJwk,
	assertPublicJwk,
	importPublicJwk,
	isSupportedAlgorithm,
	jwkThumbprint,
	SUPPORTED_ALGORITHMS,
	verifyParamsFor,
} from "../src/jwk.js";
import { exportPublicJwk, generateKeyPair } from "./helpers.js";

describe("isSupportedAlgorithm", () => {
	it("recognizes all supported algorithms", () => {
		for (const a of SUPPORTED_ALGORITHMS) expect(isSupportedAlgorithm(a)).toBe(true);
	});

	it("rejects insecure algorithms", () => {
		expect(isSupportedAlgorithm("none")).toBe(false);
		expect(isSupportedAlgorithm("HS256")).toBe(false);
		expect(isSupportedAlgorithm("HS512")).toBe(false);
	});
});

describe("assertPublicJwk", () => {
	it("rejects null and non-object", () => {
		expect(() => assertPublicJwk(null)).toThrow(TypeError);
		expect(() => assertPublicJwk("string")).toThrow(TypeError);
		expect(() => assertPublicJwk(undefined)).toThrow(TypeError);
	});

	it("rejects private key fields", () => {
		const ec = { kty: "EC", crv: "P-256", x: "x", y: "y", d: "private" };
		expect(() => assertPublicJwk(ec)).toThrow(/private field "d"/);

		const rsa = { kty: "RSA", n: "n", e: "e", p: "private" };
		expect(() => assertPublicJwk(rsa)).toThrow(/private field "p"/);
	});

	it("EC requires supported crv and x/y", () => {
		expect(() => assertPublicJwk({ kty: "EC", crv: "secp256k1", x: "x", y: "y" })).toThrow(
			/unsupported crv/,
		);
		expect(() => assertPublicJwk({ kty: "EC", crv: "P-256" })).toThrow(/x and y/);
		expect(() => assertPublicJwk({ kty: "EC", crv: "P-256", x: "x", y: "y" })).not.toThrow();
	});

	it("RSA requires n and e", () => {
		expect(() => assertPublicJwk({ kty: "RSA" })).toThrow(/n and e/);
		const validN = base64urlEncode(new Uint8Array(256).fill(0xff));
		expect(() => assertPublicJwk({ kty: "RSA", n: validN, e: "AQAB" })).not.toThrow();
	});

	it("OKP requires Ed25519 crv and x", () => {
		expect(() => assertPublicJwk({ kty: "OKP", crv: "X25519", x: "x" })).toThrow(
			/only supports Ed25519/,
		);
		expect(() => assertPublicJwk({ kty: "OKP", crv: "Ed25519" })).toThrow(/requires x/);
		expect(() => assertPublicJwk({ kty: "OKP", crv: "Ed25519", x: "x" })).not.toThrow();
	});

	it("rejects unknown kty", () => {
		expect(() => assertPublicJwk({ kty: "Unknown" })).toThrow(/unsupported kty/);
		expect(() => assertPublicJwk({})).toThrow(/unsupported kty/);
	});
});

describe("assertAlgMatchesJwk", () => {
	it("ES256 requires P-256 EC jwk", () => {
		expect(() => assertAlgMatchesJwk("ES256", { kty: "RSA", n: "n", e: "e" })).toThrow();
		expect(() =>
			assertAlgMatchesJwk("ES256", { kty: "EC", crv: "P-384", x: "x", y: "y" }),
		).toThrow(/requires crv P-256/);
		expect(() =>
			assertAlgMatchesJwk("ES256", { kty: "EC", crv: "P-256", x: "x", y: "y" }),
		).not.toThrow();
	});

	it("ES384 requires P-384", () => {
		expect(() =>
			assertAlgMatchesJwk("ES384", { kty: "EC", crv: "P-256", x: "x", y: "y" }),
		).toThrow(/requires crv P-384/);
	});

	it("ES512 requires P-521", () => {
		expect(() =>
			assertAlgMatchesJwk("ES512", { kty: "EC", crv: "P-256", x: "x", y: "y" }),
		).toThrow(/requires crv P-521/);
	});

	it("RS* and PS* require RSA", () => {
		const ec = { kty: "EC" as const, crv: "P-256" as const, x: "x", y: "y" };
		expect(() => assertAlgMatchesJwk("RS256", ec)).toThrow(/requires RSA/);
		expect(() => assertAlgMatchesJwk("PS256", ec)).toThrow(/requires RSA/);
		const rsa = { kty: "RSA" as const, n: "n", e: "e" };
		expect(() => assertAlgMatchesJwk("RS512", rsa)).not.toThrow();
		expect(() => assertAlgMatchesJwk("PS512", rsa)).not.toThrow();
	});

	it("EdDSA requires OKP", () => {
		expect(() => assertAlgMatchesJwk("EdDSA", { kty: "RSA", n: "n", e: "e" })).toThrow(
			/requires OKP/,
		);
		expect(() =>
			assertAlgMatchesJwk("EdDSA", { kty: "OKP", crv: "Ed25519", x: "x" }),
		).not.toThrow();
	});

	it("Ed25519 (RFC 9758 fully-specified alg) requires OKP with crv Ed25519", () => {
		expect(() => assertAlgMatchesJwk("Ed25519", { kty: "RSA", n: "n", e: "e" })).toThrow(
			/requires OKP/,
		);
		expect(() =>
			assertAlgMatchesJwk("Ed25519", { kty: "EC", crv: "P-256", x: "x", y: "y" }),
		).toThrow(/requires OKP/);
		expect(() =>
			assertAlgMatchesJwk("Ed25519", { kty: "OKP", crv: "Ed25519", x: "x" }),
		).not.toThrow();
	});
});

describe("jwkThumbprint", () => {
	it("matches RFC 7638 §3.1 example", async () => {
		const jwk = {
			kty: "RSA",
			n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			e: "AQAB",
		} as const;
		expect(await jwkThumbprint(jwk)).toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
	});

	it("EC P-256 thumbprint is deterministic", async () => {
		const { publicKey } = await generateKeyPair("ES256");
		const jwk = await exportPublicJwk(publicKey);
		const a = await jwkThumbprint(jwk);
		const b = await jwkThumbprint(jwk);
		expect(a).toBe(b);
		expect(a).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(a).toHaveLength(43);
	});

	it("OKP Ed25519 thumbprint format", async () => {
		const { publicKey } = await generateKeyPair("EdDSA");
		const jwk = await exportPublicJwk(publicKey);
		expect(await jwkThumbprint(jwk)).toMatch(/^[A-Za-z0-9_-]{43}$/);
	});
});

describe("importPublicJwk + verifyParamsFor", () => {
	it.each(SUPPORTED_ALGORITHMS)("imports a generated %s public key", async (alg) => {
		const { publicKey } = await generateKeyPair(alg);
		const jwk = await exportPublicJwk(publicKey);
		const key = await importPublicJwk(jwk, alg);
		expect(key.type).toBe("public");
		expect(verifyParamsFor(alg)).toBeDefined();
	});
});

describe("assertPublicJwk — kty case sensitivity (boundary)", () => {
	it.each(["ec", "Ec", "EC ", "", "oct"])("rejects kty %j", (kty) => {
		expect(() => assertPublicJwk({ kty, crv: "P-256", x: "x", y: "y" })).toThrow(
			/unsupported kty/,
		);
	});
});

describe("assertPublicJwk — missing required members per kty (boundary)", () => {
	it("EC: rejects missing crv", () => {
		expect(() => assertPublicJwk({ kty: "EC", x: "x", y: "y" })).toThrow(/unsupported crv/);
	});
	it("EC: rejects empty crv", () => {
		expect(() => assertPublicJwk({ kty: "EC", crv: "", x: "x", y: "y" })).toThrow(
			/unsupported crv/,
		);
	});
	it("EC: rejects missing x", () => {
		expect(() => assertPublicJwk({ kty: "EC", crv: "P-256", y: "y" })).toThrow(/x and y/);
	});
	it("EC: rejects missing y", () => {
		expect(() => assertPublicJwk({ kty: "EC", crv: "P-256", x: "x" })).toThrow(/x and y/);
	});
	it("RSA: rejects missing n", () => {
		expect(() => assertPublicJwk({ kty: "RSA", e: "AQAB" })).toThrow(/n and e/);
	});
	it("RSA: rejects missing e", () => {
		expect(() => assertPublicJwk({ kty: "RSA", n: "abc" })).toThrow(/n and e/);
	});
	it("OKP: rejects missing crv", () => {
		expect(() => assertPublicJwk({ kty: "OKP", x: "x" })).toThrow(/only supports Ed25519/);
	});
	it("OKP: rejects missing x", () => {
		expect(() => assertPublicJwk({ kty: "OKP", crv: "Ed25519" })).toThrow(/requires x/);
	});
});

describe("assertPublicJwk — private key detection (boundary)", () => {
	it("EC with d field is rejected", () => {
		expect(() =>
			assertPublicJwk({ kty: "EC", crv: "P-256", x: "x", y: "y", d: "secret" }),
		).toThrow(/private field "d"/);
	});
	it("RSA with d field is rejected", () => {
		expect(() => assertPublicJwk({ kty: "RSA", n: "n", e: "AQAB", d: "secret" })).toThrow(
			/private field "d"/,
		);
	});
	it("OKP with d field is rejected", () => {
		expect(() => assertPublicJwk({ kty: "OKP", crv: "Ed25519", x: "x", d: "secret" })).toThrow(
			/private field "d"/,
		);
	});
	it.each(["p", "q", "dp", "dq", "qi", "oth", "k"])("RSA with %s field is rejected", (field) => {
		expect(() => assertPublicJwk({ kty: "RSA", n: "n", e: "AQAB", [field]: "x" })).toThrow(
			new RegExp(`private field "${field}"`),
		);
	});
});

describe("assertAlgMatchesJwk — exhaustive EC crv mismatch (boundary)", () => {
	const ec = (crv: "P-256" | "P-384" | "P-521") => ({ kty: "EC", crv, x: "x", y: "y" }) as const;
	const cases = [
		{ alg: "ES256", crv: "P-384", expected: /requires crv P-256/ },
		{ alg: "ES256", crv: "P-521", expected: /requires crv P-256/ },
		{ alg: "ES384", crv: "P-256", expected: /requires crv P-384/ },
		{ alg: "ES384", crv: "P-521", expected: /requires crv P-384/ },
		{ alg: "ES512", crv: "P-256", expected: /requires crv P-521/ },
		{ alg: "ES512", crv: "P-384", expected: /requires crv P-521/ },
	] as const;
	it.each(cases)("rejects ($alg, $crv)", ({ alg, crv, expected }) => {
		expect(() => assertAlgMatchesJwk(alg, ec(crv))).toThrow(expected);
	});

	const happy = [
		{ alg: "ES256", crv: "P-256" },
		{ alg: "ES384", crv: "P-384" },
		{ alg: "ES512", crv: "P-521" },
	] as const;
	it.each(happy)("accepts ($alg, $crv)", ({ alg, crv }) => {
		expect(() => assertAlgMatchesJwk(alg, ec(crv))).not.toThrow();
	});
});

describe("importPublicJwk — WebCrypto rejection (boundary)", () => {
	// Note: Node's WebCrypto silently accepts some malformed RSA n (e.g. base64url
	// chars that decode to a too-short modulus), so we exercise EC where the
	// runtime reliably rejects truncated curve points.
	it("rejects EC jwk with truncated coordinates", async () => {
		await expect(
			importPublicJwk({ kty: "EC", crv: "P-256", x: "AA", y: "AA" }, "ES256"),
		).rejects.toThrow();
	});
	it("rejects EC jwk with mismatched curve material for ES384", async () => {
		await expect(
			importPublicJwk({ kty: "EC", crv: "P-384", x: "AA", y: "AA" }, "ES384"),
		).rejects.toThrow();
	});
});

describe("verifyParamsFor — exact value assertions (boundary)", () => {
	it("PS256 -> RSA-PSS saltLength 32", () => {
		expect(verifyParamsFor("PS256")).toEqual({ name: "RSA-PSS", saltLength: 32 });
	});
	it("PS384 -> RSA-PSS saltLength 48", () => {
		expect(verifyParamsFor("PS384")).toEqual({ name: "RSA-PSS", saltLength: 48 });
	});
	it("PS512 -> RSA-PSS saltLength 64", () => {
		expect(verifyParamsFor("PS512")).toEqual({ name: "RSA-PSS", saltLength: 64 });
	});
	it("ES256 -> ECDSA SHA-256", () => {
		expect(verifyParamsFor("ES256")).toEqual({ name: "ECDSA", hash: "SHA-256" });
	});
	it("ES384 -> ECDSA SHA-384", () => {
		expect(verifyParamsFor("ES384")).toEqual({ name: "ECDSA", hash: "SHA-384" });
	});
	it("ES512 -> ECDSA SHA-512", () => {
		expect(verifyParamsFor("ES512")).toEqual({ name: "ECDSA", hash: "SHA-512" });
	});
	it.each(["RS256", "RS384", "RS512"] as const)("%s -> RSASSA-PKCS1-v1_5", (alg) => {
		expect(verifyParamsFor(alg)).toEqual({ name: "RSASSA-PKCS1-v1_5" });
	});
	it("EdDSA -> Ed25519", () => {
		expect(verifyParamsFor("EdDSA")).toEqual({ name: "Ed25519" });
	});
});

describe("jwkThumbprint — RFC 7638 robustness (boundary)", () => {
	it("is invariant under JWK member ordering", async () => {
		const { publicKey } = await generateKeyPair("ES256");
		const jwk = await exportPublicJwk(publicKey);
		const reordered = { y: jwk.y, x: jwk.x, crv: jwk.crv, kty: jwk.kty } as typeof jwk;
		expect(await jwkThumbprint(reordered)).toBe(await jwkThumbprint(jwk));
	});

	it("ignores non-canonical members (alg, kid, use)", async () => {
		const { publicKey } = await generateKeyPair("ES256");
		const jwk = await exportPublicJwk(publicKey);
		const withExtras = { ...jwk, alg: "ES256", kid: "key-1", use: "sig" };
		expect(await jwkThumbprint(withExtras)).toBe(await jwkThumbprint(jwk));
	});

	it("ignores extras for RSA thumbprint (RFC 7638 §3.1 vector)", async () => {
		const jwk = {
			kty: "RSA",
			n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			e: "AQAB",
			alg: "RS256",
			kid: "2011-04-29",
			use: "sig",
		} as const;
		expect(await jwkThumbprint(jwk)).toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
	});
});

describe("assertPublicJwk — RSA modulus length policy (boundary)", () => {
	function rsaJwkWithModulusBytes(byteLen: number): { kty: "RSA"; n: string; e: string } {
		const bytes = new Uint8Array(byteLen).fill(0xff);
		return { kty: "RSA", n: base64urlEncode(bytes), e: "AQAB" };
	}

	it("rejects RSA jwk whose modulus exceeds 4096 bits (>512 bytes)", () => {
		expect(() => assertPublicJwk(rsaJwkWithModulusBytes(513))).toThrow(
			/must not exceed 4096 bits/,
		);
	});

	it("rejects RSA jwk whose modulus is below 2048 bits (<256 bytes)", () => {
		expect(() => assertPublicJwk(rsaJwkWithModulusBytes(255))).toThrow(/at least 2048 bits/);
	});

	it("accepts RSA jwk at exactly 2048-bit (256 byte) and 4096-bit (512 byte)", () => {
		expect(() => assertPublicJwk(rsaJwkWithModulusBytes(256))).not.toThrow();
		expect(() => assertPublicJwk(rsaJwkWithModulusBytes(512))).not.toThrow();
	});

	it("rejects RSA jwk whose n is not valid base64url", () => {
		// Characters outside the base64url alphabet trigger base64urlDecode to throw,
		// which assertPublicJwk catches and rethrows as a typed error.
		expect(() => assertPublicJwk({ kty: "RSA", n: "@@invalid@@", e: "AQAB" })).toThrow(
			/malformed n/,
		);
	});
});

describe("assertPublicJwk — prototype-pollution resilience (boundary)", () => {
	it("does not throw on valid jwk when Object.prototype carries a private field", () => {
		// oxlint-disable-next-line typescript/no-explicit-any -- intentional prototype pollution for test
		const proto = Object.prototype as any;
		try {
			proto.d = "x";
			expect(() =>
				assertPublicJwk({ kty: "EC", crv: "P-256", x: "abc", y: "def" }),
			).not.toThrow();
		} finally {
			// Must remove the polluted property entirely; setting it to undefined
			// would leave an own property on Object.prototype and break later tests.
			delete proto.d;
		}
	});
});

describe("assertPublicJwk — extra fields tolerance (boundary T-1a)", () => {
	it("tolerates extra fields like use, kid, alg in EC jwk", () => {
		expect(() =>
			assertPublicJwk({
				kty: "EC",
				crv: "P-256",
				x: "x",
				y: "y",
				use: "sig",
				kid: "key-1",
				alg: "ES256",
			}),
		).not.toThrow();
	});

	it("tolerates extra fields like use, kid, alg in RSA jwk", () => {
		const bytes = new Uint8Array(256).fill(0xff);
		expect(() =>
			assertPublicJwk({
				kty: "RSA",
				n: base64urlEncode(bytes),
				e: "AQAB",
				use: "sig",
				kid: "key-1",
				alg: "RS256",
			}),
		).not.toThrow();
	});

	it("tolerates extra fields like use, kid, alg in OKP jwk", () => {
		expect(() =>
			assertPublicJwk({
				kty: "OKP",
				crv: "Ed25519",
				x: "x",
				use: "sig",
				kid: "key-1",
				alg: "EdDSA",
			}),
		).not.toThrow();
	});
});

describe("assertAlgMatchesJwk — round-trip for all 10 algorithms (boundary T-1d)", () => {
	it.each(SUPPORTED_ALGORITHMS)("accepts a freshly generated jwk for %s", async (alg) => {
		const { publicKey } = await generateKeyPair(alg);
		const jwk = await exportPublicJwk(publicKey);
		expect(() => assertAlgMatchesJwk(alg, jwk)).not.toThrow();
	});
});

describe("jwkThumbprint — RFC 7638 §3.1 published vector (boundary T-1e)", () => {
	it("matches RFC 7638 §3.1 RSA published vector", async () => {
		const jwk = {
			kty: "RSA",
			n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			e: "AQAB",
		} as const;
		expect(await jwkThumbprint(jwk)).toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
	});
});

describe("jwk — gaps found by mutation testing", () => {
	it.each([null, "jwk", 1])(
		"K-obj: assertPublicJwk(%j) says the jwk must be an object",
		(jwk) => {
			expect(() => assertPublicJwk(jwk)).toThrow("jwk must be an object");
		},
	);

	it("K-rsa-bits: modulus errors give the size in bits", () => {
		const n = (bytes: number) => base64urlEncode(new Uint8Array(bytes).fill(1));
		expect(() => assertPublicJwk({ kty: "RSA", n: n(128), e: "AQAB" })).toThrow(
			"RSA jwk modulus must be at least 2048 bits; got 1024 bits",
		);
		expect(() => assertPublicJwk({ kty: "RSA", n: n(513), e: "AQAB" })).toThrow(
			"RSA jwk modulus must not exceed 4096 bits; got 4104 bits",
		);
	});

	it("K-rsa-e: the public exponent is 1 to 4 bytes of base64url", () => {
		const n = base64urlEncode(new Uint8Array(256).fill(1));
		const e = (bytes: number) => base64urlEncode(new Uint8Array(bytes).fill(1));
		expect(() => assertPublicJwk({ kty: "RSA", n, e: e(4) })).not.toThrow();
		expect(() => assertPublicJwk({ kty: "RSA", n, e: e(1) })).not.toThrow();
		expect(() => assertPublicJwk({ kty: "RSA", n, e: e(5) })).toThrow(
			"RSA jwk exponent must be 1 to 4 bytes; got 5",
		);
		expect(() => assertPublicJwk({ kty: "RSA", n, e: "" })).toThrow(
			"RSA jwk exponent must be 1 to 4 bytes; got 0",
		);
		expect(() => assertPublicJwk({ kty: "RSA", n, e: "A*" })).toThrow(
			"RSA jwk has malformed e (not valid base64url)",
		);
	});

	it("K-okp: EdDSA with an EC jwk is refused", async () => {
		const jwk = await exportPublicJwk((await generateKeyPair("ES256")).publicKey);
		expect(() => assertAlgMatchesJwk("EdDSA", jwk)).toThrow(/requires OKP jwk/);
	});
});

describe("jwkThumbprint — RFC 7638 members per key type", () => {
	// Naive model: the required members in lexicographic order, SHA-256, base64url.
	const model = async (members: Record<string, string>) => {
		const json = `{${Object.keys(members)
			.sort()
			.map((k) => `"${k}":"${members[k]}"`)
			.join(",")}}`;
		const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(json));
		return base64urlEncode(new Uint8Array(digest));
	};

	it.each(["ES256", "RS256", "EdDSA"] as const)(
		"T-model: %s thumbprint matches the model",
		async (alg) => {
			const jwk = (await exportPublicJwk((await generateKeyPair(alg)).publicKey)) as Record<
				string,
				string
			>;
			const required =
				jwk.kty === "EC"
					? { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y }
					: jwk.kty === "RSA"
						? { e: jwk.e, kty: "RSA", n: jwk.n }
						: { crv: jwk.crv, kty: "OKP", x: jwk.x };
			expect(await jwkThumbprint(jwk as never)).toBe(await model(required));
		},
	);
});

describe("importPublicJwk — key handle", () => {
	it("K-extract: the imported key is not extractable and only verifies", async () => {
		const jwk = await exportPublicJwk((await generateKeyPair("ES256")).publicKey);
		const key = await importPublicJwk(jwk, "ES256");
		expect(key.extractable).toBe(false);
		expect(key.usages).toEqual(["verify"]);
	});
});
