import { createServer as createHttpServer } from "node:http";
import { type AddressInfo, createServer as createTcpServer, type Server } from "node:net";

import { Redis as UpstashRedis } from "@upstash/redis";
import { Hono } from "hono";
import IORedis from "ioredis";
import { createClient } from "redis";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { dpop } from "../../src/middleware.js";
import { type RedisStoreClient, redisStore } from "../../src/stores/redis.js";
import { freshJti, generateKeyPair, nowSeconds, signProof } from "../helpers.js";

/**
 * The real client libraries, talking to a tiny in-process Redis that implements SET (NX, EX).
 * (GET and DEL are kept so connection setup and future commands stay realistic.) ioredis and node-redis speak RESP over TCP; @upstash/redis speaks its REST protocol
 * over HTTP. This checks what each client actually sends, not what a hand-written mock accepts.
 */
type Entry = { value: string; ttl?: number };
const data = new Map<string, Entry>();

const runCommand = (args: string[]): string | number | null => {
	const [name, ...rest] = args;
	switch (name.toUpperCase()) {
		case "GET":
			return data.get(rest[0])?.value ?? null;
		case "DEL":
			return rest.filter((k) => data.delete(k)).length;
		case "SET": {
			const [key, value, ...opts] = rest;
			let nx = false;
			let ttl: number | undefined;
			for (let i = 0; i < opts.length; i++) {
				const opt = opts[i].toUpperCase();
				if (opt === "NX") nx = true;
				else if (opt === "EX") ttl = Number(opts[++i]);
				else throw new Error(`ERR syntax error near ${opts[i]}`);
			}
			if (nx && data.has(key)) return null;
			data.set(key, { value, ttl });
			return "OK";
		}
		default:
			// Connection setup (CLIENT SETINFO, SELECT, ...)
			return "OK";
	}
};

const encodeResp = (reply: string | number | null | Error): string => {
	if (reply instanceof Error) return `-${reply.message}\r\n`;
	if (reply === null) return "$-1\r\n";
	if (typeof reply === "number") return `:${reply}\r\n`;
	if (reply === "OK") return "+OK\r\n";
	return `$${Buffer.byteLength(reply)}\r\n${reply}\r\n`;
};

/**
 * Parses complete RESP arrays of bulk strings from the buffer; returns them and the rest.
 * Lengths are bytes, so this assumes ASCII payloads, which every value in these tests is.
 */
const parseResp = (buffer: string): { commands: string[][]; rest: string } => {
	const commands: string[][] = [];
	let pos = 0;
	while (pos < buffer.length) {
		const start = pos;
		const header = buffer.indexOf("\r\n", pos);
		if (header === -1) break;
		const count = Number(buffer.slice(pos + 1, header));
		pos = header + 2;
		const args: string[] = [];
		for (let i = 0; i < count; i++) {
			const lenEnd = buffer.indexOf("\r\n", pos);
			if (lenEnd === -1) return { commands, rest: buffer.slice(start) };
			const len = Number(buffer.slice(pos + 1, lenEnd));
			if (buffer.length < lenEnd + 2 + len + 2)
				return { commands, rest: buffer.slice(start) };
			args.push(buffer.slice(lenEnd + 2, lenEnd + 2 + len));
			pos = lenEnd + 2 + len + 2;
		}
		commands.push(args);
	}
	return { commands, rest: buffer.slice(pos) };
};

let respServer: Server;
let respPort: number;
let httpServer: ReturnType<typeof createHttpServer>;
let httpUrl: string;

beforeAll(async () => {
	respServer = createTcpServer((socket) => {
		let buffer = "";
		socket.setEncoding("utf8");
		socket.on("data", (chunk: string) => {
			buffer += chunk;
			const { commands, rest } = parseResp(buffer);
			buffer = rest;
			for (const command of commands) {
				let reply: string | number | null | Error;
				try {
					reply = runCommand(command);
				} catch (error) {
					reply = error as Error;
				}
				socket.write(encodeResp(reply));
				if (command[0].toUpperCase() === "QUIT") socket.end();
			}
		});
	});
	await new Promise<void>((resolve) => respServer.listen(0, "127.0.0.1", resolve));
	respPort = (respServer.address() as AddressInfo).port;

	httpServer = createHttpServer((req, res) => {
		let body = "";
		req.on("data", (chunk) => {
			body += chunk;
		});
		req.on("end", () => {
			const run = (args: unknown[]) => {
				try {
					return { result: runCommand(args.map(String)) };
				} catch (error) {
					return { error: (error as Error).message };
				}
			};
			res.setHeader("content-type", "application/json");
			// Auto-pipelining posts a batch of commands to /pipeline.
			const parsed = JSON.parse(body) as unknown[];
			res.end(
				JSON.stringify(
					req.url?.endsWith("/pipeline") ? (parsed as unknown[][]).map(run) : run(parsed),
				),
			);
		});
	});
	await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
	httpUrl = `http://127.0.0.1:${(httpServer.address() as AddressInfo).port}`;
});

afterAll(async () => {
	await new Promise((resolve) => respServer.close(resolve));
	await new Promise((resolve) => httpServer.close(resolve));
});

beforeEach(() => {
	data.clear();
});

type ClientCase = {
	name: string;
	connect: () => Promise<{ client: RedisStoreClient; close: () => Promise<unknown> }>;
};

const clients: ClientCase[] = [
	{
		name: "ioredis",
		connect: async () => {
			const client = new IORedis({
				port: respPort,
				host: "127.0.0.1",
				enableReadyCheck: false,
				maxRetriesPerRequest: 0,
			});
			return { client, close: () => client.quit() };
		},
	},
	{
		name: "node-redis",
		connect: async () => {
			const client = await createClient({ url: `redis://127.0.0.1:${respPort}` }).connect();
			return { client, close: () => client.destroy() };
		},
	},
	{
		name: "@upstash/redis",
		connect: async () => ({
			client: new UpstashRedis({ url: httpUrl, token: "test", enableTelemetry: false }),
			close: async () => {},
		}),
	},
];

describe.each(clients)("redisStore with $name", ({ connect }) => {
	let client: RedisStoreClient;
	let close: () => Promise<unknown>;

	beforeAll(async () => {
		({ client, close } = await connect());
	});

	afterAll(async () => {
		await close();
	});

	it("RC1: check() accepts a jti once, then reports the replay (SET NX)", async () => {
		const store = redisStore({ client });
		const expiresAt = Date.now() + 60_000;
		expect(await store.check("a", expiresAt)).toBe(true);
		expect(await store.check("a", expiresAt)).toBe(false);
	});

	it("RC2: check() sends the remaining window as Redis EX under the key prefix", async () => {
		const store = redisStore({ client, keyPrefix: "p:" });
		await store.check("a", Date.now() + 120_000);
		expect(data.get("p:a")).toEqual({ value: "1", ttl: 120 });
	});

	it("RC3: the middleware rejects the same proof sent twice", async () => {
		const app = new Hono();
		app.use("*", dpop({ nonceStore: redisStore({ client }) }));
		app.get("/api/me", (c) => c.text("ok"));
		const url = "https://localhost/api/me";
		const keyPair = await generateKeyPair("ES256");
		const jwt = await signProof({
			alg: "ES256",
			keyPair,
			payload: { jti: freshJti(), htm: "GET", htu: url, iat: nowSeconds() },
		});
		const send = () => app.request(url, { headers: { DPoP: jwt } });

		expect((await send()).status).toBe(200);
		const replay = await send();
		expect(replay.status).toBe(401);
		expect(((await replay.json()) as { code: string }).code).toBe("JTI_REPLAY");
	});
});
