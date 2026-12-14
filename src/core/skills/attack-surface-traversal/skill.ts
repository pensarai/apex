import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const attackSurfaceTraversalSkill = loadBuiltInSkill(
  "attack-surface-traversal",
  raw,
);
