import { Button } from "@pensarai/design-system/ui/button";
import { Minus, Square, X } from "lucide-react";

const controls = [
  { action: "close", label: "Close window", Icon: X },
  { action: "minimize", label: "Minimize window", Icon: Minus },
  {
    action: "toggle-maximize",
    label: "Maximize or restore window",
    Icon: Square,
  },
] as const;

export type WindowAction = (typeof controls)[number]["action"];

export function WindowControls({
  onAction,
}: {
  onAction: (action: WindowAction) => void;
}) {
  if (navigator.platform.includes("Mac")) {
    return <div className="app-native-controls" aria-hidden="true" />;
  }

  return (
    <div className="app-window-controls electrobun-webkit-app-region-no-drag">
      {controls.map(({ action, label, Icon }) => (
        <Button
          key={action}
          size="sm"
          variant="ghost"
          aria-label={label}
          title={label}
          onClick={() => onAction(action)}
        >
          <Icon size={14} aria-hidden="true" />
        </Button>
      ))}
    </div>
  );
}
