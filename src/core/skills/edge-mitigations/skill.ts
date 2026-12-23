import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const edgeMitigationsSkill = loadBuiltInSkill("edge-mitigations", raw);
