import { Button } from "@pensarai/design-system/ui/button";
import { Input } from "@pensarai/design-system/ui/input";
import {
  RadioGroup,
  RadioGroupItem,
} from "@pensarai/design-system/ui/radio-group";
import { ArrowRight, Search } from "lucide-react";
import { useId, useState } from "react";
import type { AccountState } from "../settings/contract";

type Workspace = Extract<
  AccountState,
  { stage: "choose" }
>["workspaces"][number];

export function WorkspacePicker({
  workspaces,
  selectedId,
  onSelect,
  onContinue,
  busy,
}: {
  workspaces: Workspace[];
  selectedId: string;
  onSelect: (id: string) => void;
  onContinue: (workspace: Workspace) => void;
  busy: boolean;
}) {
  const [query, setQuery] = useState("");
  const groupId = useId();
  const search = query.trim().toLowerCase();
  const visible = workspaces.filter(
    ({ name, slug }) =>
      name.toLowerCase().includes(search) ||
      slug.toLowerCase().includes(search),
  );
  const defaultId = workspaces.length === 1 ? workspaces[0].id : "";
  const selected = visible.find(({ id }) => id === (selectedId || defaultId));

  return (
    <form
      className="pensar-auth-picker"
      onSubmit={(event) => {
        event.preventDefault();
        if (selected && !busy) onContinue(selected);
      }}
    >
      {workspaces.length >= 5 && (
        <div className="pensar-auth-search">
          <Search size={16} aria-hidden="true" />
          <Input
            aria-label="Search workspaces"
            placeholder="Search workspaces"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
      )}
      {visible.length ? (
        <RadioGroup
          className="pensar-auth-workspaces"
          aria-label="Pensar workspaces"
          orientation="vertical"
          value={selected?.id ?? ""}
          onValueChange={onSelect}
          disabled={busy}
        >
          {visible.map((workspace) => {
            const id = `${groupId}-${workspace.id}`;
            return (
              <label
                key={workspace.id}
                htmlFor={id}
                className="pensar-auth-workspace"
                data-selected={selected?.id === workspace.id || undefined}
              >
                <span className="pensar-auth-workspace-icon" aria-hidden="true">
                  {workspace.name.trim().slice(0, 1).toUpperCase()}
                </span>
                <span className="pensar-auth-workspace-name">
                  <strong id={`${id}-name`}>{workspace.name}</strong>
                  {workspace.slug && <small>{workspace.slug}</small>}
                </span>
                <RadioGroupItem
                  id={id}
                  value={workspace.id}
                  aria-labelledby={`${id}-name`}
                />
              </label>
            );
          })}
        </RadioGroup>
      ) : (
        <p className="pensar-auth-empty" role="status">
          No workspaces match your search.
        </p>
      )}
      <Button
        className="pensar-auth-primary"
        variant="constructive"
        type="submit"
        disabled={!selected || busy}
      >
        Continue <ArrowRight size={16} aria-hidden="true" />
      </Button>
    </form>
  );
}
