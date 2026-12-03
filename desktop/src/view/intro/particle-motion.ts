import type { ParticleVariant } from "./fixtures";

export const particleMotion = {
  particles: {
    tint: 0x63d4a1,
    trail: 0.55,
    path: `
      vec3 incoming(vec3 target, vec3 source, float travel, float time) {
        float latitude = source.z * 2.0 - 1.0;
        float radius = (0.91 + 4.00 * sqrt(source.y)) * sqrt(1.0 - latitude * latitude);
        float angle = source.x * TAU + time * (0.64 + 0.34 * source.z) + 1.75 * travel;
        vec3 orbit = vec3(cos(angle) * radius, sin(angle) * radius, latitude * 2.14);
        orbit.xy *= vec2(1.14, 0.85);
        orbit.z += sin(angle * 2.0 + time) * 0.28;
        return mix(orbit, target, travel);
      }
    `,
  },
  "particle-depth": {
    tint: 0x9beac7,
    trail: 1.35,
    path: `
      vec3 incoming(vec3 target, vec3 source, float travel, float time) {
        float angle = source.x * TAU + 0.34 * time;
        float radius = 0.89 + 3.64 * sqrt(source.y);
        float depth = source.z * 2.0 - 1.0;
        vec3 field = vec3(vec2(cos(angle), sin(angle)) * radius, 3.5 * depth);
        field.xy *= vec2(1.16, 0.77);
        field.xy += target.xy * (0.16 + source.y * 0.21);
        vec3 point = mix(field, target, travel);
        point.z += sin(travel * 3.14159) * 0.90 * depth;
        return point;
      }
    `,
  },
  "particle-crosswind": {
    tint: 0x43ca82,
    trail: 1.08,
    path: `
      vec3 incoming(vec3 target, vec3 source, float travel, float time) {
        float side = sign(source.x - 0.5);
        float edge = abs(source.x * 2.0 - 1.0);
        float spread = source.y * 2.0 - 1.0;
        vec3 current = vec3(
          side * (1.02 + edge * 5.20),
          -side * 0.96 + 1.80 * spread,
          (source.z - 0.5) * 2.45
        );
        current.x += side * 0.20 * sin(time * 3.0 + source.z * TAU);
        vec3 point = mix(current, target, travel);
        float billow = sin(travel * 3.14159);
        point.y += side * (0.62 + 0.52 * spread) * billow;
        point.z += 0.60 * sin(time * 2.3 + source.z * TAU) * billow;
        return point;
      }
    `,
  },
} satisfies Record<
  ParticleVariant,
  { tint: number; trail: number; path: string }
>;
