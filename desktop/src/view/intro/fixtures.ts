export const particleFixtures = [
  {
    id: "particles",
    title: "Orbital drift",
    description: "A loose cloud curls inward from every direction.",
  },
  {
    id: "particle-depth",
    title: "Depth rush",
    description: "Near and far particles meet through the depth of the mark.",
  },
  {
    id: "particle-crosswind",
    title: "Crosswind",
    description: "Two broad currents sweep in from opposite sides.",
  },
] as const;

export type ParticleVariant = (typeof particleFixtures)[number]["id"];

export const fixtures = [
  {
    id: "assembly",
    title: "Extrusion assembly",
    description: "Five layers of ASCII spin into a sculpted mark.",
  },
  particleFixtures[0],
  {
    id: "scan",
    title: "Scan reveal",
    description: "A light sweeps across a wireframe and exposes the metal.",
  },
] as const;

export type IntroVariant = (typeof fixtures)[number]["id"] | ParticleVariant;

export function isParticleVariant(
  variant: IntroVariant,
): variant is ParticleVariant {
  return variant !== "assembly" && variant !== "scan";
}

export const loopSeconds = 7.2;
export const stillSeconds = 4.8;
export const particleLoopSeconds = 5.85;
export const particleSpinEnd = 3.67;
