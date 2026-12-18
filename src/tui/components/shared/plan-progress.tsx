import { useTerminalDimensions } from "@opentui/react";
import { useState } from "react";
import type { PlanSnapshot } from "../../../core/harness/plan";
import { useTheme } from "../../theme";

const SYMBOLS = { pending: "○", in_progress: "◉", completed: "✓" } as const;

export function PlanProgress({ snapshot }: { snapshot: PlanSnapshot | null }) {
  const { colors } = useTheme();
  const { height } = useTerminalDimensions();
  const [expanded, setExpanded] = useState(false);
  if (!snapshot || snapshot.plan.length === 0) return null;
  const completed = snapshot.plan.filter(
    (item) => item.status === "completed",
  ).length;
  const current = snapshot.plan.find(
    (item) => item.status === "in_progress",
  )?.step;
  return (
    <box
      flexDirection="column"
      flexShrink={0}
      overflow="hidden"
      paddingLeft={2}
      paddingRight={2}
    >
      <text
        fg={colors.text}
        overflow="hidden"
        onMouseDown={() => setExpanded((value) => !value)}
      >
        {`${expanded ? "▾" : "▸"} Plan  ${completed}/${snapshot.plan.length} complete  ${current ?? (completed === snapshot.plan.length ? "All steps complete" : "No step in progress")}`}
      </text>
      {expanded && (
        <scrollbox
          maxHeight={Math.max(2, Math.floor(height / 3))}
          overflow="hidden"
        >
          {snapshot.plan.map((item, index) => (
            <text
              // biome-ignore lint/suspicious/noArrayIndexKey: plan rows are ordered slots with no identity or local state
              key={index}
              overflow="hidden"
              fg={
                item.status === "in_progress"
                  ? colors.primary
                  : colors.textMuted
              }
            >
              {`  ${SYMBOLS[item.status]} ${item.step}`}
            </text>
          ))}
          {snapshot.explanation && (
            <text overflow="hidden" fg={colors.textMuted}>
              {snapshot.explanation}
            </text>
          )}
        </scrollbox>
      )}
    </box>
  );
}
