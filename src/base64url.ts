const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

export function base64urlEncode(input: Uint8Array | string): string {
	const bytes = typeof input === "string" ? encoder.encode(input) : input;
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

export function base64urlDecode(input: string): Uint8Array<ArrayBuffer> {
	if (!BASE64URL_RE.test(input)) {
		throw new TypeError("invalid base64url");
	}
	// atob is forgiving-base64: it takes unpadded input and throws on a length of 4n + 1.
	const binary = atob(input.replace(/-/g, "+").replace(/_/g, "/"));
	// An index loop, not Uint8Array.from(binary, fn): that walks the string iterator, ~10x slower.
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes;
}

export function base64urlDecodeToString(input: string): string {
	return decoder.decode(base64urlDecode(input));
}
