import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const dependencyUpgradesSkill = loadBuiltInSkill(
  "dependency-upgrades",
  raw,
);
