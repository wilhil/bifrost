/** API access for native role groups (POC). */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { apiClient } from "@/lib/api-client";
import type { components } from "@/lib/v1";

export type RoleGroupSummary = components["schemas"]["RoleGroupSummary"];
export type RoleGroupDetail = components["schemas"]["RoleGroupDetail"];
export type RoleGroupCreate = components["schemas"]["RoleGroupCreate"];
export type RoleGroupUpdate = components["schemas"]["RoleGroupUpdate"];

const GROUPS_KEY = ["role-groups"] as const;

export async function listRoleGroups(includeArchived = false): Promise<RoleGroupSummary[]> {
	const { data, error, response } = await apiClient.GET("/api/role-groups", {
		params: { query: { include_archived: includeArchived } },
	});
	if (error) throw new Error(`Could not load role groups (${response.status})`);
	return data ?? [];
}

export async function getRoleGroup(groupId: string): Promise<RoleGroupDetail> {
	const { data, error, response } = await apiClient.GET("/api/role-groups/{group_id}", {
		params: { path: { group_id: groupId } },
	});
	if (error) throw new Error(`Could not load the role group (${response.status})`);
	return data!;
}

export function useRoleGroups(includeArchived = false) {
	return useQuery({
		queryKey: [...GROUPS_KEY, includeArchived],
		queryFn: () => listRoleGroups(includeArchived),
	});
}

export function useRoleGroup(groupId: string | undefined) {
	return useQuery({
		queryKey: [...GROUPS_KEY, "detail", groupId],
		queryFn: () => getRoleGroup(groupId!),
		enabled: !!groupId,
	});
}

export function useCreateRoleGroup() {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async (body: RoleGroupCreate) => {
			const { data, error, response } = await apiClient.POST("/api/role-groups", {
				body,
			});
			if (error) throw new Error(`Could not create the role group (${response.status})`);
			return data!;
		},
		onSuccess: () => client.invalidateQueries({ queryKey: GROUPS_KEY }),
	});
}

export function useUpdateRoleGroup() {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async ({ groupId, body }: { groupId: string; body: RoleGroupUpdate }) => {
			const { data, error, response } = await apiClient.PATCH("/api/role-groups/{group_id}", {
				params: { path: { group_id: groupId } },
				body,
			});
			if (error) throw new Error(`Could not update the role group (${response.status})`);
			return data!;
		},
		onSuccess: () => client.invalidateQueries({ queryKey: GROUPS_KEY }),
	});
}

export function useReplaceRoleGroupRoles() {
	const client = useQueryClient();
	return useMutation({
		mutationFn: async ({ groupId, roleIds }: { groupId: string; roleIds: string[] }) => {
			const { data, error, response } = await apiClient.PUT(
				"/api/role-groups/{group_id}/roles",
				{
					params: { path: { group_id: groupId } },
					body: { role_ids: roleIds },
				},
			);
			if (error) throw new Error(`Could not save the group's roles (${response.status})`);
			return data!;
		},
		onSuccess: () => client.invalidateQueries({ queryKey: GROUPS_KEY }),
	});
}

export interface GroupMember {
	groupId: string;
	groupName: string;
	boundaries: { kind: string; organization_id: string | null }[];
}

/**
 * Replace one user's role groups while preserving every direct role they hold.
 * The role-assignment endpoint is atomic for roles and groups together.
 */
export async function setUserRoleGroups(userId: string, groupIds: string[]): Promise<void> {
	const current = await apiClient.GET("/api/users/{user_id}/role-assignments", {
		params: { path: { user_id: userId } },
	});
	if (current.error) throw new Error("Could not read the user's current assignments");
	const body = current.data!;
	const written = await apiClient.PUT("/api/users/{user_id}/role-assignments", {
		params: { path: { user_id: userId } },
		body: {
			base_role_id: body.base_role.id,
			additional: body.additional.map((role) => ({
				role_id: role.role_id,
				boundaries: role.boundaries.map((boundary) => ({
					kind: boundary.kind,
					organization_id: boundary.organization_id,
				})),
			})),
			groups: groupIds.map((group_id) => ({ group_id })),
		},
	});
	if (written.error) {
		throw new Error(
			(written.error as { detail?: string })?.detail ??
				`Could not change group membership (${written.response.status})`,
		);
	}
}
