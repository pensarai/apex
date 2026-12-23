import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const temporaryMitigationsSkill = loadBuiltInSkill(
  "temporary-mitigations",
  raw,
);
