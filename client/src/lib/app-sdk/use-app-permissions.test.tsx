import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { BifrostProvider } from "./provider";
import { useAppPermissions } from "./use-app-permissions";

function deferred<T>() {
	let resolve!: (value: T) => void;
	const promise = new Promise<T>((done) => {
		resolve = done;
	});
	return { promise, resolve };
}

function Snapshot() {
	const { can, isLoading, error, permissions } = useAppPermissions();
	return (
		<span data-testid="snapshot">
			{String(isLoading)}|{error ? "error" : "none"}|{String(can("read"))}|
			{String(can("dns"))}|{JSON.stringify(permissions)}
		</span>
	);
}

describe("useAppPermissions", () => {
	it("is idle and empty without an app context", () => {
		render(
			<BifrostProvider baseUrl="https://dev.example" token="t">
				<Snapshot />
			</BifrostProvider>,
		);
		expect(screen.getByTestId("snapshot").textContent).toBe("false|none|false|false|{}");
	});

	it("reports the caller's declared keys", async () => {
		const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
			expect(String(input)).toBe(
				"https://dev.example/api/applications/app-1/my-permissions",
			);
			return new Response(JSON.stringify({ read: true, dns: false }), { status: 200 });
		}) as unknown as typeof fetch;

		render(
			<BifrostProvider
				baseUrl="https://dev.example"
				token="t"
				appId="app-1"
				fetchImpl={fetchImpl}
			>
				<Snapshot />
			</BifrostProvider>,
		);
		await waitFor(() =>
			expect(screen.getByTestId("snapshot").textContent).toBe(
				'false|none|true|false|{"read":true,"dns":false}',
			),
		);
	});

	it("surfaces a read failure without granting keys", async () => {
		const fetchImpl = vi.fn(
			async () => new Response(JSON.stringify({ detail: "nope" }), { status: 403 }),
		) as unknown as typeof fetch;

		render(
			<BifrostProvider
				baseUrl="https://dev.example"
				token="t"
				appId="app-1"
				fetchImpl={fetchImpl}
			>
				<Snapshot />
			</BifrostProvider>,
		);
		await waitFor(() =>
			expect(screen.getByTestId("snapshot").textContent).toBe(
				"false|error|false|false|{}",
			),
		);
	});

	it("does not expose the previous app's keys while the next app loads", async () => {
		const pending = deferred<Response>();
		const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
			const url = String(input);
			if (url.endsWith("/applications/app-1/my-permissions")) {
				return new Response(JSON.stringify({ read: true }), { status: 200 });
			}
			if (url.endsWith("/applications/app-2/my-permissions")) {
				return pending.promise;
			}
			throw new Error(`unexpected request ${url}`);
		}) as unknown as typeof fetch;

		function Switcher() {
			const [appId, setAppId] = useState("app-1");
			return (
				<BifrostProvider
					baseUrl="https://dev.example"
					token="t"
					appId={appId}
					fetchImpl={fetchImpl}
				>
					<Snapshot />
					<button type="button" onClick={() => setAppId("app-2")}>
						switch
					</button>
				</BifrostProvider>
			);
		}

		render(<Switcher />);
		await waitFor(() =>
			expect(screen.getByTestId("snapshot").textContent).toBe(
				'false|none|true|false|{"read":true}',
			),
		);

		fireEvent.click(screen.getByRole("button", { name: "switch" }));
		expect(screen.getByTestId("snapshot").textContent).toBe("true|none|false|false|{}");

		pending.resolve(new Response(JSON.stringify({ dns: true }), { status: 200 }));
		await waitFor(() =>
			expect(screen.getByTestId("snapshot").textContent).toBe(
				'false|none|false|true|{"dns":true}',
			),
		);
	});
});
