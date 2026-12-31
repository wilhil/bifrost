import { useMemo, useState } from "react";
import { ChevronsUpDown, UsersRound } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
	Command,
	CommandEmpty,
	CommandGroup,
	CommandInput,
	CommandItem,
	CommandList,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { useRoleGroups } from "@/services/roleGroups";

export interface RoleGroupMultiSelectProps {
	value: string[];
	onChange: (next: string[]) => void;
	disabled?: boolean;
	placeholder?: string;
	triggerClassName?: string;
}

/** Searchable multi-select for native role groups. */
export function RoleGroupMultiSelect({
	value,
	onChange,
	disabled = false,
	placeholder = "Select role groups...",
	triggerClassName,
}: RoleGroupMultiSelectProps) {
	const [open, setOpen] = useState(false);
	const { data: groups, isLoading } = useRoleGroups();
	const blocked = disabled || isLoading;
	const selected = useMemo(() => new Set(value), [value]);

	const toggle = (id: string) => {
		if (blocked) return;
		const next = new Set(selected);
		if (next.has(id)) next.delete(id);
		else next.add(id);
		onChange(Array.from(next));
	};

	const summary =
		value.length === 0
			? placeholder
			: value.length === 1
				? (groups?.find((group) => group.id === value[0])?.name ?? "1 selected")
				: `${value.length} groups`;

	return (
		<Popover open={open && !blocked} onOpenChange={setOpen}>
			<PopoverTrigger asChild>
				<Button
					type="button"
					variant="outline"
					role="combobox"
					aria-expanded={open && !blocked}
					disabled={blocked}
					className={`min-h-11 w-full justify-between font-normal ${triggerClassName ?? ""}`}
				>
					<span className="flex min-w-0 items-center gap-2">
						<UsersRound className="h-4 w-4 shrink-0 opacity-60" />
						<span className="truncate">{summary}</span>
					</span>
					<ChevronsUpDown className="ml-2 h-4 w-4 shrink-0 opacity-50" />
				</Button>
			</PopoverTrigger>
			<PopoverContent className="w-[--radix-popover-trigger-width] p-0" align="start">
				<Command>
					<CommandInput placeholder="Search role groups..." />
					<CommandList>
						<CommandEmpty>No role groups.</CommandEmpty>
						<CommandGroup>
							{groups?.map((group) => (
								<CommandItem
									key={group.id}
									value={group.name}
									onSelect={() => toggle(group.id)}
								>
									<span className="flex-1 truncate">{group.name}</span>
									<span className="text-xs text-muted-foreground">
										{group.role_count} roles
									</span>
									{selected.has(group.id) ? <span className="ml-2">✓</span> : null}
								</CommandItem>
							))}
						</CommandGroup>
					</CommandList>
				</Command>
			</PopoverContent>
		</Popover>
	);
}
