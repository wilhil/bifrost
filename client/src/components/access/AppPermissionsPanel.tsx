import { forwardRef, useImperativeHandle, useState } from "react";
import { Loader2 } from "lucide-react";
import { toast } from "sonner";

import { RoleGroupMultiSelect } from "@/components/access/RoleGroupMultiSelect";
import { RolesMultiSelect } from "@/components/forms/RolesMultiSelect";
import {
	useAppPermissions,
	useSaveAppPermissionGrants,
} from "@/services/appPermissions";

interface AppPermissionsPanelProps {
	applicationId: string;
}

interface Draft {
	roleIds: string[];
	groupIds: string[];
}

export interface AppPermissionsPanelHandle {
	/** Persist every declared key's mapping; called by the parent Save. */
	save: () => Promise<boolean>;
}

/**
 * App Edit → Access Level → App Permissions. Maps roles (and role groups) to
 * each permission the installed App declares. Saves with the dialog's Save.
 */
export const AppPermissionsPanel = forwardRef<
	AppPermissionsPanelHandle,
	AppPermissionsPanelProps
>(function AppPermissionsPanel({ applicationId }, ref) {
	const { data: declarations = [], isLoading } = useAppPermissions(applicationId);
	const save = useSaveAppPermissionGrants();
	const [drafts, setDrafts] = useState<Record<string, Draft>>({});

	const valueFor = (declaration: (typeof declarations)[number]): Draft =>
		drafts[declaration.key] ?? {
			roleIds: declaration.role_ids ?? [],
			groupIds: declaration.group_ids ?? [],
		};

	const update = (key: string, patch: Partial<Draft>) => {
		setDrafts((current) => ({
			...current,
			[key]: { ...(current[key] ?? { roleIds: [], groupIds: [] }), ...patch },
		}));
	};

	useImperativeHandle(
		ref,
		() => ({
			save: async () => {
				try {
					for (const declaration of declarations) {
						if (declaration.is_retired) continue;
						const draft = valueFor(declaration);
						await save.mutateAsync({
							applicationId,
							key: declaration.key,
							roleIds: draft.roleIds,
							groupIds: draft.groupIds,
						});
					}
					return true;
				} catch (error) {
					toast.error(
						error instanceof Error
							? error.message
							: "Could not save the App permission mappings",
					);
					return false;
				}
			},
		}),
		[applicationId, declarations, drafts, save],
	);

	if (isLoading) {
		return (
			<div className="flex items-center gap-2 text-sm text-muted-foreground">
				<Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> Loading App permissions…
			</div>
		);
	}

	const active = declarations.filter((declaration) => !declaration.is_retired);
	if (active.length === 0) {
		return (
			<p className="text-sm text-muted-foreground">
				This App declares no permissions. Add a <code>bifrost.permissions</code> list to its{" "}
				<code>package.json</code> and redeploy.
			</p>
		);
	}

	return (
		<div className="space-y-4">
			<p className="text-xs text-muted-foreground">
				A mapping grants the key to everyone holding one of the selected roles or role groups.
				Mappings never change app code, and a fresh installation starts ungranted.
			</p>
			{active.map((declaration) => {
				const draft = valueFor(declaration);
				return (
					<div key={declaration.key} className="space-y-2 rounded-md border p-3">
						<div className="flex flex-wrap items-baseline gap-2">
							<span className="text-sm font-medium">{declaration.label}</span>
							<span className="font-mono text-xs text-muted-foreground">
								{declaration.key}
							</span>
						</div>
						{declaration.description ? (
							<p className="text-xs text-muted-foreground">{declaration.description}</p>
						) : null}
						<div className="grid gap-2 sm:grid-cols-2">
							<div className="space-y-1">
								<span className="text-xs text-muted-foreground">Roles</span>
								<RolesMultiSelect
									value={draft.roleIds}
									onChange={(roleIds) => update(declaration.key, { roleIds })}
								/>
							</div>
							<div className="space-y-1">
								<span className="text-xs text-muted-foreground">Role groups</span>
								<RoleGroupMultiSelect
									value={draft.groupIds}
									onChange={(groupIds) => update(declaration.key, { groupIds })}
								/>
							</div>
						</div>
					</div>
				);
			})}
		</div>
	);
});
