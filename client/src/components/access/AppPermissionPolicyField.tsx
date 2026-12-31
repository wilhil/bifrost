import { useState } from "react";
import { KeyRound, Loader2, Save } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import {
	useAppPermissionPolicy,
	useAppPermissions,
	useSaveAppPermissionPolicy,
} from "@/services/appPermissions";
import { listInstalledApps } from "@/services/appPermissions";
import { useQuery } from "@tanstack/react-query";

interface AppPermissionPolicyFieldProps {
	entityType: "app" | "workflow" | "agent";
	entityId: string | undefined;
	disabled?: boolean;
}

/**
 * The opt-in entry audience: one installed App and one or more of its declared
 * keys. Any selected key admits, subject to every native operation/scope check.
 */
export function AppPermissionPolicyField({
	entityType,
	entityId,
	disabled = false,
}: AppPermissionPolicyFieldProps) {
	const { data: policy, isLoading: policyLoading } = useAppPermissionPolicy(
		entityType,
		entityId,
	);
	const { data: apps = [] } = useQuery({
		queryKey: ["installed-apps"],
		queryFn: listInstalledApps,
	});
	const [applicationId, setApplicationId] = useState("");
	const [keys, setKeys] = useState<string[]>([]);
	const [revision, setRevision] = useState<number | null>(null);
	const { data: declarations = [], isLoading: declarationsLoading } = useAppPermissions(
		applicationId || undefined,
	);
	const save = useSaveAppPermissionPolicy();

	const [syncedPolicy, setSyncedPolicy] = useState(policy);
	if (policy !== syncedPolicy) {
		setSyncedPolicy(policy);
		if (policy) {
			setApplicationId(policy.application_id);
			setKeys(policy.permission_keys);
			setRevision(policy.revision);
		}
	}

	const toggleKey = (key: string) => {
		setKeys((current) =>
			current.includes(key) ? current.filter((item) => item !== key) : [...current, key],
		);
	};

	const submit = async () => {
		if (!entityId || !applicationId || keys.length === 0) return;
		try {
			const saved = await save.mutateAsync({
				entityType,
				entityId,
				applicationId,
				keys,
				expectedRevision: revision,
			});
			setRevision(saved.revision);
			toast.success("App Permission entry saved");
		} catch (error) {
			toast.error(error instanceof Error ? error.message : "Could not save the entry policy");
		}
	};

	if (!entityId) {
		return (
			<p className="text-sm text-muted-foreground">
				Save this resource once before binding an App Permission entry.
			</p>
		);
	}

	return (
		<div className="space-y-3 rounded-md border p-3">
			<div className="flex items-center gap-2">
				<KeyRound className="h-4 w-4 text-muted-foreground" />
				<Label className="text-sm">App Permission entry</Label>
			</div>
			<p className="text-xs text-muted-foreground">
				Selecting this mode replaces the ordinary audience for entry. A caller needs one of the
				selected keys, and every native operation, organisation and Solution restriction still
				applies.
			</p>
			<div className="space-y-2">
				<Label htmlFor="app-permission-app" className="text-xs">
					Installed App
				</Label>
				<Select
					value={applicationId}
					onValueChange={(value) => {
						setApplicationId(value);
						setKeys([]);
					}}
					disabled={disabled || policyLoading}
				>
					<SelectTrigger id="app-permission-app" className="min-h-11">
						<SelectValue placeholder="Choose an installed App" />
					</SelectTrigger>
					<SelectContent>
						{apps.map((app) => (
							<SelectItem key={app.id} value={app.id}>
								{app.name}
							</SelectItem>
						))}
					</SelectContent>
				</Select>
			</div>
			{applicationId ? (
				<div className="space-y-2">
					<Label className="text-xs">Permissions (any one admits)</Label>
					{declarationsLoading ? (
						<div className="flex items-center gap-2 text-xs text-muted-foreground">
							<Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" /> Loading declarations…
						</div>
					) : declarations.length === 0 ? (
						<p className="text-xs text-muted-foreground">
							This App declares no permissions in its current build.
						</p>
					) : (
						<div className="grid gap-1">
							{declarations
								.filter((declaration) => !declaration.is_retired)
								.map((declaration) => (
									<label
										key={declaration.key}
										className="flex items-start gap-2 rounded p-1 text-sm hover:bg-muted/50"
									>
										<input
											type="checkbox"
											className="mt-1"
											checked={keys.includes(declaration.key)}
											onChange={() => toggleKey(declaration.key)}
											disabled={disabled}
										/>
										<span>
											<span className="font-medium">{declaration.label}</span>
											<span className="ml-2 font-mono text-xs text-muted-foreground">
												{declaration.key}
											</span>
											{declaration.description ? (
												<span className="block text-xs text-muted-foreground">
													{declaration.description}
												</span>
											) : null}
										</span>
									</label>
								))}
						</div>
					)}
				</div>
			) : null}
			<div className="flex items-center gap-2">
				<Button
					type="button"
					size="sm"
					onClick={submit}
					disabled={disabled || save.isPending || !applicationId || keys.length === 0}
				>
					{save.isPending ? (
						<Loader2 className="mr-2 h-4 w-4 animate-spin motion-reduce:animate-none" />
					) : (
						<Save className="mr-2 h-4 w-4" />
					)}
					Save entry policy
				</Button>
				{policy ? (
					<span className="text-xs text-muted-foreground">revision {revision}</span>
				) : (
					<span className="text-xs text-muted-foreground">no policy yet</span>
				)}
			</div>
		</div>
	);
}
