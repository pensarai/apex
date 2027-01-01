import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const configurationHardeningSkill = loadBuiltInSkill(
  "configuration-hardening",
  raw,
);
