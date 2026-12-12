import { loadBuiltInSkill } from "../loader";
import raw from "./SKILL.text";

export const promptInjectionSkill = loadBuiltInSkill("prompt-injection", raw);
