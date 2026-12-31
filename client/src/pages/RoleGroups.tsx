import { useState } from "react";
import { Link } from "react-router-dom";
import { Archive, Loader2, Pencil, Plus, Save, UsersRound } from "lucide-react";
import { toast } from "sonner";

import { RolesMultiSelect } from "@/components/forms/RolesMultiSelect";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
	Dialog,
	DialogContent,
	DialogDescription,
	DialogFooter,
	DialogHeader,
	DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import {
	getRoleGroup,
	useCreateRoleGroup,
	useReplaceRoleGroupRoles,
	useRoleGroup,
	useRoleGroups,
	useUpdateRoleGroup,
	type RoleGroupSummary,
} from "@/services/roleGroups";

interface EditorState {
	group?: RoleGroupSummary;
	name: string;
	description: string;
	roleIds: string[];
}

/** One group: its roles are edited directly on the row. */
function GroupRow({
	group,
	onEdit,
	onArchive,
}: {
	group: RoleGroupSummary;
	onEdit: (group: RoleGroupSummary) => void;
	onArchive: (group: RoleGroupSummary) => void;
}) {
	const { data: detail, isLoading } = useRoleGroup(group.id);
	const replaceRoles = useReplaceRoleGroupRoles();
	const [roleIds, setRoleIds] = useState<string[] | null>(null);
	const [saving, setSaving] = useState(false);

	const value = roleIds ?? (detail?.roles ?? []).map((role) => role.id);
	const save = async () => {
		if (roleIds === null) return;
		setSaving(true);
		try {
			await replaceRoles.mutateAsync({ groupId: group.id, roleIds });
			setRoleIds(null);
			toast.success(`Saved roles for ${group.name}`);
		} catch (error) {
			toast.error(error instanceof Error ? error.message : "Could not save the roles");
		} finally {
			setSaving(false);
		}
	};

	return (
		<div className="space-y-3 p-4">
			<div className="flex flex-wrap items-start justify-between gap-3">
				<div className="min-w-0 space-y-1">
					<div className="flex flex-wrap items-center gap-2">
						<span className="font-medium">{group.name}</span>
						{group.is_archived ? <Badge variant="secondary">Archived</Badge> : null}
						<Badge variant="outline">
							<UsersRound className="mr-1 h-3 w-3" />
							{group.assigned_user_count} members
						</Badge>
					</div>
					{group.description ? (
						<p className="text-xs text-muted-foreground">{group.description}</p>
					) : null}
				</div>
				<div className="flex items-center gap-2">
					<Button variant="outline" size="sm" onClick={() => onEdit(group)}>
						<Pencil className="mr-2 h-3 w-3" /> Rename
					</Button>
					<Button variant="ghost" size="sm" onClick={() => onArchive(group)}>
						<Archive className="mr-2 h-3 w-3" />
						{group.is_archived ? "Restore" : "Archive"}
					</Button>
				</div>
			</div>
			{isLoading ? (
				<Skeleton className="h-9 w-full" />
			) : (
				<div className="flex flex-wrap items-end gap-2">
					<div className="min-w-0 flex-1 space-y-1">
						<span className="text-xs text-muted-foreground">
							Roles this group confers
						</span>
						<RolesMultiSelect
							value={value}
							onChange={setRoleIds}
						/>
					</div>
					<Button
						size="sm"
						onClick={save}
						disabled={saving || roleIds === null}
						className="mb-0.5"
					>
						{saving ? (
							<Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" />
						) : (
							<Save className="mr-2 h-4 w-4" />
						)}
						Save roles
					</Button>
				</div>
			)}
		</div>
	);
}

export default function RoleGroups() {
	const { data: groups = [], isLoading } = useRoleGroups(true);
	const createGroup = useCreateRoleGroup();
	const updateGroup = useUpdateRoleGroup();
	const [editor, setEditor] = useState<EditorState | null>(null);
	const [saving, setSaving] = useState(false);

	const openCreate = () => setEditor({ name: "", description: "", roleIds: [] });
	const openEdit = async (group: RoleGroupSummary) => {
		try {
			const detail = await getRoleGroup(group.id);
			setEditor({
				group,
				name: detail.name,
				description: detail.description ?? "",
				roleIds: (detail.roles ?? []).map((role) => role.id),
			});
		} catch (error) {
			toast.error(error instanceof Error ? error.message : "Could not load the group");
		}
	};

	const save = async () => {
		if (!editor || !editor.name.trim()) return;
		setSaving(true);
		try {
			if (editor.group) {
				await updateGroup.mutateAsync({
					groupId: editor.group.id,
					body: {
						name: editor.name.trim(),
						description: editor.description || null,
					},
				});
			} else {
				await createGroup.mutateAsync({
					name: editor.name.trim(),
					description: editor.description || null,
					role_ids: editor.roleIds,
				});
			}
			toast.success(editor.group ? "Role group saved" : "Role group created");
			setEditor(null);
		} catch (error) {
			toast.error(error instanceof Error ? error.message : "Could not save the role group");
		} finally {
			setSaving(false);
		}
	};

	const archive = async (group: RoleGroupSummary) => {
		try {
			await updateGroup.mutateAsync({
				groupId: group.id,
				body: { is_archived: !group.is_archived },
			});
			toast.success(group.is_archived ? "Role group restored" : "Role group archived");
		} catch (error) {
			toast.error(error instanceof Error ? error.message : "Could not archive the group");
		}
	};

	return (
		<div className="mx-auto w-full max-w-5xl space-y-6 px-4 py-6">
			<div className="flex flex-wrap items-start justify-between gap-3">
				<div>
					<h1 className="text-xl font-semibold">Role Groups</h1>
					<p className="text-sm text-muted-foreground">
						Bundle regular roles such as Engineer. A group confers only its roles, at
						the boundary where the group is assigned. Roles are ordinary roles:{" "}
						<Link to="/roles" className="font-medium underline underline-offset-2">
							create a new role on the Roles page
						</Link>{" "}
						and then add it to a group here.
					</p>
				</div>
				<Button onClick={openCreate}>
					<Plus className="mr-2 h-4 w-4" /> New role group
				</Button>
			</div>

			{isLoading ? (
				<div className="space-y-2">
					<Skeleton className="h-24 w-full" />
					<Skeleton className="h-24 w-full" />
				</div>
			) : groups.length === 0 ? (
				<div className="rounded-md border p-6 text-sm text-muted-foreground">
					No role groups yet. Create one, then add regular roles directly below.
				</div>
			) : (
				<div className="divide-y rounded-md border">
					{groups.map((group) => (
						<GroupRow
							key={group.id}
							group={group}
							onEdit={openEdit}
							onArchive={archive}
						/>
					))}
				</div>
			)}

			<Dialog open={!!editor} onOpenChange={(open) => !open && setEditor(null)}>
				<DialogContent>
					<DialogHeader>
						<DialogTitle>
							{editor?.group ? "Edit role group" : "New role group"}
						</DialogTitle>
						<DialogDescription>
							Groups contain ordinary additional roles only: no builtin, base,
							wildcard or privileged roles.
						</DialogDescription>
					</DialogHeader>
					{editor ? (
						<div className="space-y-4">
							<div className="space-y-2">
								<Label htmlFor="group-name">Name</Label>
								<Input
									id="group-name"
									value={editor.name}
									onChange={(event) =>
										setEditor({ ...editor, name: event.target.value })
									}
									placeholder="DNS Duty"
								/>
							</div>
							<div className="space-y-2">
								<Label htmlFor="group-description">Description</Label>
								<Textarea
									id="group-description"
									value={editor.description}
									onChange={(event) =>
										setEditor({ ...editor, description: event.target.value })
									}
									placeholder="Engineers who answer DNS requests"
								/>
							</div>
							{!editor.group ? (
								<div className="space-y-2">
									<Label>Roles</Label>
									<RolesMultiSelect
										value={editor.roleIds}
										onChange={(roleIds) => setEditor({ ...editor, roleIds })}
									/>
								</div>
							) : null}
						</div>
					) : null}
					<DialogFooter>
						<Button variant="outline" onClick={() => setEditor(null)}>
							Cancel
						</Button>
						<Button onClick={save} disabled={saving || !editor?.name.trim()}>
							{saving ? (
								<Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" />
							) : (
								<Save className="mr-2 h-4 w-4" />
							)}
							Save
						</Button>
					</DialogFooter>
				</DialogContent>
			</Dialog>
		</div>
	);
}
