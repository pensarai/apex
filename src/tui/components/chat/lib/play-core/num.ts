/**
 * GLSL-style Math Utilities
 *
 * Common math functions for animations.
 * Ported from pensarai play-core utilities.
 */

/** Clamp value to range */
export function clamp(x: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, x));
}

/** Smoothstep interpolation */
export function smoothstep(edge0: number, edge1: number, x: number): number {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}
