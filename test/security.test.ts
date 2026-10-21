import type { ToolInfo } from "@earendil-works/pi-coding-agent";
import { describe, expect, it } from "vitest";
import { redactHeaders, redactSensitive, sanitizeClone, sanitizeTools } from "../src/security.ts";

describe("redaction", () => {
	it("redacts credential-shaped keys without removing observable content", () => {
		const input = {
			api_key: "secret",
			content: "keep this prompt",
			nested: { accessToken: "secret-2", model: "gpt" },
		};
		expect(redactSensitive(input)).toEqual({
			api_key: "[REDACTED]",
			content: "keep this prompt",
			nested: { accessToken: "[REDACTED]", model: "gpt" },
		});
	});

	it("redacts sensitive response headers case-insensitively", () => {
		expect(redactHeaders({ "Set-Cookie": "private", "x-request-id": "req-1" })).toEqual({
			"Set-Cookie": "[REDACTED]",
			"x-request-id": "req-1",
		});
	});

	it("handles circular payloads", () => {
		const input: Record<string, unknown> = {};
		input.self = input;
		expect(redactSensitive(input)).toEqual({ self: "[Circular]" });
	});

	it("safely clones objects and strips function properties", () => {
		const tool = {
			name: "codemode",
			description: "execute code",
			parameters: { type: "object", properties: { code: { type: "string" } } },
			reachesTools: (input: { code: string }) => ["read", "write"],
			nested: {
				helper: () => true,
				valid: 123,
			},
		} as unknown as ToolInfo;

		const sanitized = sanitizeTools([tool]);
		expect(sanitized).toEqual([
			{
				name: "codemode",
				description: "execute code",
				parameters: { type: "object", properties: { code: { type: "string" } } },
				nested: { valid: 123 },
			},
		]);
		expect("reachesTools" in sanitized[0]).toBe(false);
		expect("helper" in (sanitized[0] as any).nested).toBe(false);
	});

	it("omits functions in redactSensitive payloads", () => {
		const input = {
			model: "gpt-4",
			callback: () => "fn",
			nested: { fn: () => {} },
		};
		expect(redactSensitive(input)).toEqual({ model: "gpt-4", nested: {} });
	});
});
