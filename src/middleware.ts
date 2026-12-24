import type { Context } from "hono";
import { createMiddleware } from "hono/factory";

import { DPoPErrors, DPoPProofError, type ProblemDetail, problemResponse } from "./errors.js";
import {
	isSupportedAlgorithm,
	type JwsAlgorithm,
	jwkThumbprint,
	SUPPORTED_ALGORITHMS,
} from "./jwk.js";
import { assertNonNegativeNumber } from "./options.js";
import type { DPoPEnv, DPoPOptions, DPoPVerifiedProof } from "./types.js";
import {
	computeAth,
	normalizeHtu,
	type ParsedProof,
	parseProof,
	verifyProofClaims,
	verifyProofSignature,
} from "./verify.js";

const DEFAULT_IAT_TOLERANCE = 60;
const DEFAULT_JTI_TTL_MS = 5 * 60_000;
const DEFAULT_MAX_PROOF_SIZE = 8192;
const DEFAULT_MAX_ACCESS_TOKEN_SIZE = 4096;
const DPOP_HEADER = "DPoP";
const DPOP_NONCE_HEADER = "DPoP-Nonce";
const AUTHORIZATION_HEADER = "Authorization";
// `DPoP <token>`, scheme in any case, one or more spaces before the token.
const DPOP_AUTHORIZATION = /^dpop +(.+)/i;

const sizingEncoder = new TextEncoder();

export function dpop(options: DPoPOptions) {
	const {
		nonceStore,
		algorithms = SUPPORTED_ALGORITHMS,
		iatTolerance = DEFAULT_IAT_TOLERANCE,
		jtiTtl = DEFAULT_JTI_TTL_MS,
		getRequestUrl,
		getAccessToken,
		requireAccessToken = false,
		onError,
		nonceProvider,
		maxProofSize = DEFAULT_MAX_PROOF_SIZE,
		maxAccessTokenSize = DEFAULT_MAX_ACCESS_TOKEN_SIZE,
		clock = Date.now,
		htuComparison = "strict",
		allowFutureIat = false,
	} = options;

	// Fail fast on unsupported algs at factory time. Without this, a TypeScript
	// escape hatch (`["EvilAlg" as any]`) would survive factory creation and
	// only surface at request time as "unsupported alg", which is harder to
	// catch in development and lets a misconfiguration ship to production.
	for (const alg of algorithms) {
		if (!isSupportedAlgorithm(alg)) {
			throw new TypeError(
				`Unsupported algorithm in algorithms option: ${String(alg)}. ` +
					`Allowed: ${SUPPORTED_ALGORITHMS.join(", ")}`,
			);
		}
	}

	assertNonNegativeNumber("iatTolerance", iatTolerance);
	assertNonNegativeNumber("jtiTtl", jtiTtl);
	assertNonNegativeNumber("maxProofSize", maxProofSize);
	assertNonNegativeNumber("maxAccessTokenSize", maxAccessTokenSize);

	const allowed = new Set<JwsAlgorithm>(algorithms);
	const algsHint = algorithms.join(" ");

	return createMiddleware<DPoPEnv>(async (c, next) => {
		const errorResponse = (problem: ProblemDetail) =>
			respondWithProblem(problem, c, onError, algsHint);

		const proofHeader = c.req.header(DPOP_HEADER);
		if (!proofHeader) {
			return errorResponse(DPoPErrors.invalidProof("DPoP header is missing"));
		}

		// Size shield: bound the input before any decode/parse work.
		if (sizingEncoder.encode(proofHeader).length > maxProofSize) {
			return errorResponse(
				DPoPErrors.invalidProof(`DPoP header exceeds ${maxProofSize} bytes`),
			);
		}

		// RFC 9449 §4.3: exactly one DPoP header. The Headers API joins multiple
		// same-name headers with ", "; DPoP proofs are base64url-only and never
		// contain commas, so a comma-space sequence is a positive signal of
		// header smuggling.
		if (proofHeader.includes(", ")) {
			return errorResponse(DPoPErrors.invalidProof("multiple DPoP headers are not allowed"));
		}

		// Resolve and size-check the access token BEFORE expensive crypto work.
		// An attacker with their own valid keypair could otherwise force the
		// server to TextEncoder.encode + crypto.subtle.digest a multi-megabyte
		// `Authorization: DPoP ...` value during ath verification before being
		// rejected. Bounded DoS — fail fast on size first.
		const accessToken = await resolveAccessToken(c, getAccessToken);
		// encode(undefined) is empty, so a missing token always passes this check.
		if (sizingEncoder.encode(accessToken).length > maxAccessTokenSize) {
			return errorResponse(
				DPoPErrors.invalidProof(`access token exceeds ${maxAccessTokenSize} bytes`),
			);
		}

		let parsed: ParsedProof;
		let wallClockLead: number;
		try {
			parsed = parseProof(proofHeader, allowed);

			const requestUrl = getRequestUrl ? await getRequestUrl(c) : c.req.url;
			// Read once per request: this is the time the freshness check accepts, so it cannot be
			// a NaN later, when the jti expiry is computed from it.
			const nowMs = clock();
			wallClockLead = Date.now() - nowMs;
			verifyProofClaims(parsed, {
				htm: c.req.method,
				htu: requestUrl,
				now: Math.floor(nowMs / 1000),
				iatTolerance,
				htuComparison,
				allowFutureIat,
			});

			await verifyProofSignature(parsed);
		} catch (err) {
			if (err instanceof DPoPProofError) return errorResponse(err.problem);
			throw err;
		}

		// The error path (use_dpop_nonce) and the success-path echo are mutually
		// exclusive, so a request invokes the provider at most once — no memo needed.
		const issueNonce = nonceProvider ? () => nonceProvider.issueNonce(c) : undefined;

		// Nonce challenge (RFC 9449 §8). Run after sig verification so that we
		// only mint nonces for cryptographically valid proofs — prevents nonce
		// flooding from unauthenticated clients.
		if (nonceProvider && issueNonce) {
			const nonceClaim = parsed.payload.nonce;
			// Always invoke isValid so the request-handling time does not depend on
			// whether the nonce claim is present. Distinguishing "missing nonce" from
			// "invalid nonce" by the absence of the provider RPC is a small timing
			// oracle for shared-store providers (Redis, KV) — close it. Provider
			// implementations are expected to treat the empty string as invalid.
			const candidate = typeof nonceClaim === "string" ? nonceClaim : "";
			const nonceOk = await nonceProvider.isValid(candidate, c);
			if (!nonceOk) {
				return errorResponse(DPoPErrors.useNonce(await issueNonce()));
			}
		}

		if (requireAccessToken && !accessToken) {
			return errorResponse(DPoPErrors.missingAccessToken());
		}
		if (accessToken !== undefined) {
			if (typeof parsed.payload.ath !== "string") {
				return errorResponse(
					DPoPErrors.invalidProof(
						"ath claim is required when an access token is presented",
					),
				);
			}
			// A plain comparison is enough: both sides are public (the client sent the token
			// and the ath), so the comparison time reveals nothing the caller does not know.
			if ((await computeAth(accessToken)) !== parsed.payload.ath) {
				return errorResponse(DPoPErrors.athMismatch());
			}
		}

		// jti replay check is last so leak-free: only valid proofs reach the store.
		// Freshness compares whole seconds, so the proof is accepted until the end of
		// second iat + iatTolerance; the jti must be kept at least that long whatever
		// jtiTtl says, or the last second would accept a replay.
		const expiresAt = Math.max(
			parsed.payload.iat * 1000 + jtiTtl,
			(parsed.payload.iat + iatTolerance + 1) * 1000,
		);
		// Stores measure expiry on the wall clock; carry over the remaining time as seen
		// by `clock`, so a skewed clock neither forgets a jti early nor stores a past one.
		const fresh = await nonceStore.check(parsed.payload.jti, expiresAt + wallClockLead);
		if (!fresh) {
			return errorResponse(DPoPErrors.jtiReplay());
		}

		const jkt = await jwkThumbprint(parsed.header.jwk);
		const verified: DPoPVerifiedProof = {
			jkt,
			jti: parsed.payload.jti,
			jwk: parsed.header.jwk,
			htm: parsed.payload.htm,
			htu: normalizeHtu(parsed.payload.htu, htuComparison),
			iat: parsed.payload.iat,
			ath: parsed.payload.ath,
			raw: parsed.raw,
		};
		c.set("dpop", verified);

		await next();

		// Echo the current nonce on success so clients learn it without an extra
		// challenge round-trip (RFC 9449 §8 recommendation).
		if (issueNonce) {
			// c.header() copies the response first: the headers of one that came from fetch() or
			// Response.redirect() are immutable, and set() on them throws.
			c.header(DPOP_NONCE_HEADER, await issueNonce());
		}
	});
}

async function resolveAccessToken(
	c: Context,
	override?: DPoPOptions["getAccessToken"],
): Promise<string | undefined> {
	if (override) return override(c);
	// RFC 7235 §2.1: the scheme is case-insensitive; the token after it is opaque and kept
	// as sent. Headers arrive with surrounding whitespace trimmed, so "DPoP   " is just "DPoP".
	return c.req.header(AUTHORIZATION_HEADER)?.match(DPOP_AUTHORIZATION)?.[1];
}

function respondWithProblem(
	problem: ProblemDetail,
	c: Context,
	onError: DPoPOptions["onError"] | undefined,
	algsHint: string,
): Response | Promise<Response> {
	// Surface supported algs on every 401 — RFC 9449 §7.1 lets clients
	// discover the server's algorithm preferences without trial-and-error.
	const enriched: ProblemDetail = {
		...problem,
		wwwAuthExtras: { ...problem.wwwAuthExtras, algs: algsHint },
	};
	return onError ? onError(enriched, c) : problemResponse(enriched);
}
