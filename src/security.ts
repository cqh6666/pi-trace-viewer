import type { ToolInfo } from "@earendil-works/pi-coding-agent";

const SENSITIVE_KEY = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|client[-_]?secret|password)$/i;

export function sanitizeClone<T>(value: T, seen = new WeakSet<object>()): T {
	if (value === null || typeof value !== "object") {
		return typeof value === "function" ? (undefined as unknown as T) : value;
	}
	if (seen.has(value)) return "[Circular]" as unknown as T;
	seen.add(value);

	if (Array.isArray(value)) {
		return value.map((item) => sanitizeClone(item, seen)) as unknown as T;
	}

	const result: Record<string, unknown> = {};
	for (const [key, item] of Object.entries(value)) {
		if (typeof item === "function") continue;
		const cloned = sanitizeClone(item, seen);
		if (cloned !== undefined) {
			result[key] = cloned;
		}
	}
	return result as T;
}

export function sanitizeTools(tools: ToolInfo[]): ToolInfo[] {
	return tools.map((tool) => sanitizeClone(tool));
}

export function redactSensitive(value: unknown, seen = new WeakSet<object>()): unknown {
	if (value === null || typeof value !== "object") {
		return typeof value === "function" ? undefined : value;
	}
	if (seen.has(value)) return "[Circular]";
	seen.add(value);

	if (Array.isArray(value)) return value.map((item) => redactSensitive(item, seen));

	const result: Record<string, unknown> = {};
	for (const [key, item] of Object.entries(value)) {
		if (typeof item === "function") continue;
		result[key] = SENSITIVE_KEY.test(key) ? "[REDACTED]" : redactSensitive(item, seen);
	}
	return result;
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
	return Object.fromEntries(
		Object.entries(headers).map(([key, value]) => [key, SENSITIVE_KEY.test(key) ? "[REDACTED]" : value]),
	);
}
