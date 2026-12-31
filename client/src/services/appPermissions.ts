/** API access for App Defined Permissions (POC). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiClient } from "@/lib/api-client";
import type { components } from "@/lib/v1";

export type AppPermissionDeclaration = components["schemas"]["AppPermissionDeclaration"];
export type AppPermissionPolicy = components["schemas"]["AppPermissionPolicyPublic"];
export type ApplicationPublic = components["schemas"]["ApplicationPublic"];

export const APP_PERMISSIONS_KEY = ["app-permissions"] as const;
export const APP_POLICY_KEY = ["app-permission-policy"] as const;

export async function listInstalledApps(): Promise<ApplicationPublic[]> {
	const { data, error, response } = await apiClient.GET("/api/applications", {});
	if (error) throw new Error(`Could not load applications (${response.status})`);
	return data?.applications ?? [];
}

export async function getAppPermissions(applicationId: string): Promise<AppPermissionDeclaration[]> {
	const { data, error, response } = await apiClient.GET(
		"/api/applications/{application_id}/permissions",
		{ params: { path: { application_id: applicationId } } },
	);
	if (error) throw new Error(`Could not load App permissions (${response.status})`);
	return data?.permissions ?? [];
}

export function useAppPermissions(applicationId: string | undefined) {
	return useQuery({
		queryKey: [...APP_PERMISSIONS_KEY, applicationId],
		queryFn: () => getAppPermissions(applicationId!),
		enabled: !!applicationId,
	});
}

export function useSaveAppPermissionGrants() {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async ({
			applicationId,
			key,
			roleIds,
			groupIds,
		}: {
			applicationId: string;
			key: string;
			roleIds: string[];
			groupIds: string[];
		}) => {
			const { data, error, response } = await apiClient.PUT(
				"/api/applications/{application_id}/permissions/{key}",
				{
					params: { path: { application_id: applicationId, key } },
					body: { role_ids: roleIds, group_ids: groupIds },
				},
			);
			if (error) throw new Error(`Could not save the permission mapping (${response.status})`);
			return data!;
		},
		onSuccess: () => client.invalidateQueries({ queryKey: APP_PERMISSIONS_KEY }),
	});
}

export async function getPolicy(
	entityType: "app" | "workflow" | "agent",
	entityId: string,
): Promise<AppPermissionPolicy | null> {
	const { data, error, response } = await apiClient.GET(
		"/api/app-permission-policies/{entity_type}/{entity_id}",
		{ params: { path: { entity_type: entityType, entity_id: entityId } } },
	);
	if (response.status === 404) return null;
	if (error) throw new Error(`Could not load the entry policy (${response.status})`);
	return data ?? null;
}

export function useAppPermissionPolicy(
	entityType: "app" | "workflow" | "agent",
	entityId: string | undefined,
) {
	return useQuery({
		queryKey: [...APP_POLICY_KEY, entityType, entityId],
		queryFn: () => getPolicy(entityType, entityId!),
		enabled: !!entityId,
	});
}

export function useSaveAppPermissionPolicy() {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async ({
			entityType,
			entityId,
			applicationId,
			keys,
			expectedRevision,
		}: {
			entityType: "app" | "workflow" | "agent";
			entityId: string;
			applicationId: string;
			keys: string[];
			expectedRevision: number | null;
		}) => {
			const { data, error, response } = await apiClient.PUT(
				"/api/app-permission-policies/{entity_type}/{entity_id}",
				{
					params: { path: { entity_type: entityType, entity_id: entityId } },
					body: {
						application_id: applicationId,
						permission_keys: keys,
						expected_revision: expectedRevision,
					},
				},
			);
			if (error) {
				const detail = (error as { detail?: string })?.detail;
				throw new Error(detail ?? `Could not save the entry policy (${response.status})`);
			}
			return data!;
		},
		onSuccess: () => client.invalidateQueries({ queryKey: APP_POLICY_KEY }),
	});
}
