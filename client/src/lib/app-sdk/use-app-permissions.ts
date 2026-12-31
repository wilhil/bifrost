/**
 * The caller's App Permissions, for showing or hiding controls.
 *
 * `useAppPermissions()` reads `GET /api/applications/{appId}/my-permissions`
 * once per provider. The response is a caller-only snapshot of the App's
 * declared keys (`{ dns: true }`), derived from the authenticated app
 * context: no role ids, mappings, or other users' data.
 *
 * This is a convenience, never the security boundary. Each protected
 * operation must be enforced server-side: the workflow's own
 * `app_permissions.require(key)` check, the resource's entry policy, and
 * native operation/scope checks.
 */
import { useEffect, useState } from "react";

import { useBifrostContext } from "./provider";

export interface AppPermissions {
	/** Whether the caller currently holds this App permission. */
	can: (key: string) => boolean;
	/** The caller's snapshot; empty until loaded or when unavailable. */
	permissions: Record<string, boolean>;
	isLoading: boolean;
	error: Error | null;
}

interface SnapshotState {
	permissions: Record<string, boolean>;
	error: Error | null;
}

const requests = new WeakMap<typeof fetch, Map<string, Promise<SnapshotState>>>();

function requestSnapshot(authedFetch: typeof fetch, appId: string): Promise<SnapshotState> {
	let byApp = requests.get(authedFetch);
	if (!byApp) {
		byApp = new Map();
		requests.set(authedFetch, byApp);
	}
	let request = byApp.get(appId);
	if (!request) {
		request = authedFetch(`/api/applications/${appId}/my-permissions`).then(
			async (response) =>
				response.ok
					? { permissions: (await response.json()) as Record<string, boolean>, error: null }
					: {
							permissions: {},
							error: new Error(`Could not read app permissions (${response.status})`),
						},
			(error: unknown) => ({
				permissions: {},
				error: error instanceof Error ? error : new Error(String(error)),
			}),
		);
		request.then((state) => {
			if (state.error && byApp?.get(appId) === request) byApp.delete(appId);
		});
		byApp.set(appId, request);
	}
	return request;
}

export function useAppPermissions(): AppPermissions {
	const { appId, authedFetch } = useBifrostContext();
	const [state, setState] = useState<{ appId: string; snapshot: SnapshotState } | null>(null);

	useEffect(() => {
		if (!appId) return;
		let active = true;
		void requestSnapshot(authedFetch, appId).then((next) => {
			if (active) setState({ appId, snapshot: next });
		});
		return () => {
			active = false;
		};
	}, [appId, authedFetch]);

	const current = appId && state?.appId === appId ? state.snapshot : null;
	const permissions = current?.permissions ?? {};
	return {
		can: (key: string) => permissions[key] === true,
		permissions,
		isLoading: Boolean(appId) && current === null,
		error: current?.error ?? null,
	};
}
