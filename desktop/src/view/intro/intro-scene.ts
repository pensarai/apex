import { MARK_PATH } from "@pensarai/design-system/logos";
import {
  BufferGeometry,
  CanvasTexture,
  Color,
  DirectionalLight,
  EdgesGeometry,
  Euler,
  ExtrudeGeometry,
  Float32BufferAttribute,
  Group,
  LineBasicMaterial,
  LineSegments,
  type Material,
  Matrix3,
  Matrix4,
  Mesh,
  MeshBasicMaterial,
  MeshStandardMaterial,
  NeutralToneMapping,
  PerspectiveCamera,
  Plane,
  PMREMGenerator,
  Points,
  Scene,
  ShaderMaterial,
  Vector2,
  Vector3,
  Vector4,
  WebGLRenderer,
  type WebGLRenderTarget,
} from "three";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";
import { SVGLoader } from "three/addons/loaders/SVGLoader.js";
import { MeshSurfaceSampler } from "three/addons/math/MeshSurfaceSampler.js";
import {
  type IntroVariant,
  isParticleVariant,
  loopSeconds,
  type ParticleVariant,
  particleLoopSeconds,
  particleSpinEnd,
} from "./fixtures";
import { particleMotion } from "./particle-motion";

const smooth = (from: number, to: number, value: number) => {
  const t = Math.min(1, Math.max(0, (value - from) / (to - from)));
  return t * t * (3 - 2 * t);
};

function createMark() {
  const { paths } = new SVGLoader().parse(
    `<svg xmlns="http://www.w3.org/2000/svg"><path d="${MARK_PATH}"/></svg>`,
  );
  const geometry = new ExtrudeGeometry(SVGLoader.createShapes(paths[0]), {
    depth: 156,
    bevelEnabled: true,
    bevelSegments: 3,
    bevelSize: 12,
    bevelThickness: 13,
    curveSegments: 6,
  });
  geometry.center();
  geometry.rotateX(Math.PI);
  geometry.scale(1 / 480, 1 / 480, 1 / 480);
  return geometry;
}

const glyphs = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+*=/<>:#%$@";
const atlasColumns = 8;
const atlasRows = Math.ceil(glyphs.length / atlasColumns);

function createGlyphAtlas() {
  const cell = 48;
  const canvas = document.createElement("canvas");
  canvas.width = cell * atlasColumns;
  canvas.height = cell * atlasRows;
  const context = canvas.getContext("2d");
  if (!context) throw new Error("Could not draw the ASCII glyphs.");
  context.fillStyle = "white";
  context.font = "600 36px monospace";
  context.textAlign = "center";
  context.textBaseline = "middle";
  for (const [index, glyph] of Array.from(glyphs).entries()) {
    context.fillText(
      glyph,
      ((index % atlasColumns) + 0.5) * cell,
      (Math.floor(index / atlasColumns) + 0.51) * cell,
    );
  }
  return new CanvasTexture(canvas);
}

function makeAssembly(group: Group, atlas: CanvasTexture) {
  const mask = document.createElement("canvas").getContext("2d");
  if (!mask) throw new Error("Could not sample the Pensar mark.");
  const path = new Path2D(MARK_PATH);
  const spacing = 1080 / 42;
  const positions: number[] = [];
  const symbols: number[] = [];

  for (let y = spacing / 2; y < 1080; y += spacing) {
    for (let x = spacing / 2; x < 1080; x += spacing) {
      if (!mask.isPointInPath(path, x, y)) continue;
      positions.push((x - 540) / 480, (540 - y) / 480, 0);
      symbols.push(Math.random() * glyphs.length);
    }
  }

  const geometry = new BufferGeometry();
  geometry.setAttribute("position", new Float32BufferAttribute(positions, 3));
  geometry.setAttribute("symbol", new Float32BufferAttribute(symbols, 1));
  const plateTints = [0x386951, 0x4c9670, 0x57b98c, 0x94e0b6, 0xd8ffe9];
  const plates = plateTints.map((color, index) => {
    const material = new ShaderMaterial({
      uniforms: {
        atlas: { value: atlas },
        tint: { value: new Color(color) },
        pointScale: { value: 1 },
        phase: { value: 0 },
        layer: { value: index },
      },
      vertexShader: `
        attribute float symbol;
        uniform float pointScale;
        uniform float phase;
        uniform float layer;
        varying float glyph;
        varying float light;

        void main() {
          vec4 view = modelViewMatrix * vec4(position, 1.0);
          gl_Position = projectionMatrix * view;
          gl_PointSize = 0.073 * pointScale / -view.z;

          float sweep = abs(position.y + phase * 2.0 - 2.0 - layer * 0.22);
          float highlight = exp(-10.0 * sweep);
          glyph = mod(floor(symbol + layer * 13.0 + floor(highlight * 4.0)), ${glyphs.length}.0);
          light = 0.56 + 0.28 * fract(symbol * 0.61) + highlight * 0.62;
        }
      `,
      fragmentShader: `
        uniform sampler2D atlas;
        uniform vec3 tint;
        varying float glyph;
        varying float light;

        void main() {
          vec2 cell = vec2(mod(glyph, ${atlasColumns}.0), floor(glyph / ${atlasColumns}.0));
          vec2 uv = (cell + gl_PointCoord) / vec2(${atlasColumns}.0, ${atlasRows}.0);
          float ink = texture2D(atlas, vec2(uv.x, 1.0 - uv.y)).a;
          if (ink < 0.19) discard;
          gl_FragColor = vec4(tint * light, smoothstep(0.18, 0.73, ink));
          #include <colorspace_fragment>
        }
      `,
      transparent: true,
    });
    const plate = new Points(geometry, material);
    group.add(plate);
    return plate;
  });

  return (time: number, pointScale: number) => {
    const spin = 1 - smooth(0, 3.6, time);
    group.rotation.set(-0.28 + spin * 0.64, -0.53 + spin * 4.7, spin * 0.32);
    group.position.z = -0.55 * spin;
    for (const [index, plate] of plates.entries()) {
      const layer = index - 2;
      const spread = 1 - smooth(0.4 + index * 0.22, 2.15 + index * 0.28, time);
      const angle = index * 1.7;
      plate.position.set(
        Math.cos(angle) * 0.72 * spread,
        Math.sin(angle) * 0.58 * spread,
        layer * (0.16 + 0.53 * spread),
      );
      plate.rotation.z = layer * 0.38 * spread;
      plate.material.uniforms.phase.value = time;
      plate.material.uniforms.pointScale.value = pointScale;
    }
    group.rotation.y += Math.sin(time * 1.18) * 0.22 * (1 - spin);
  };
}

const particleGatherEnd = 3.14;
const particleSpinStart = 0.48;
const trailSeconds = 0.068;
const wakeSegments = 16;
const wakeLifetime = 0.53;
const wakeCap = 0.064;

function createParticleUniforms() {
  return {
    targetScale: { value: 1 },
    wakePaths: {
      value: Array.from({ length: wakeSegments }, () => new Vector4()),
    },
    wakeShape: {
      value: Array.from({ length: wakeSegments }, () => new Vector3()),
    },
    wakeBounds: { value: new Vector4() },
    wakeCount: { value: 0 },
    aspect: { value: 1 },
  };
}

function makeParticles(
  group: Group,
  variant: ParticleVariant,
  uniforms: ReturnType<typeof createParticleUniforms>,
) {
  const motion = particleMotion[variant];
  const count = 9300;
  const positions = new Float32Array(count * 3);
  const origins = new Float32Array(count * 3);
  const normals = new Float32Array(count * 3);
  const seeds = new Float32Array(count);
  const point = new Vector3();
  const normal = new Vector3();
  const mark = createMark();

  try {
    const sampler = new MeshSurfaceSampler(new Mesh(mark, [])).build();
    for (let i = 0; i < count; i += 1) {
      sampler.sample(point, normal);
      point.z *= 1.72;
      point.toArray(positions, i * 3);
      normal.toArray(normals, i * 3);
      origins[i * 3] = Math.random();
      origins[i * 3 + 1] = Math.random();
      origins[i * 3 + 2] = Math.random();
      seeds[i] = Math.random();
    }
  } finally {
    mark.dispose();
  }

  const cloud = new BufferGeometry();
  cloud.setAttribute("position", new Float32BufferAttribute(positions, 3));
  cloud.setAttribute("origin", new Float32BufferAttribute(origins, 3));
  cloud.setAttribute("surfaceNormal", new Float32BufferAttribute(normals, 3));
  cloud.setAttribute("seed", new Float32BufferAttribute(seeds, 1));
  const angles = new Euler();
  const transform = new Matrix4();
  const markRotation = new Matrix3();
  const previousMarkRotation = new Matrix3();
  const spinRate = variant === "particle-crosswind" ? 0.92 : 0;
  const turnMark = (rotation: Matrix3, time: number) => {
    const spin = smooth(particleSpinStart, particleSpinEnd, time);
    const opening = 1 - smooth(0, particleGatherEnd, time);
    const span = particleSpinEnd - particleSpinStart;
    const turn = Math.min(1, Math.max(0, (time - particleSpinStart) / span));
    // Match the approach speed to the continuous turn as the mark faces forward.
    const coast =
      span * turn * turn * (turn - 1) + Math.max(0, time - particleSpinEnd);
    const yaw = (Math.PI * 2 * spin + spinRate * coast) % (Math.PI * 2);
    angles.set(-0.27 * (1 - spin), yaw, -0.11 * opening);
    rotation.setFromMatrix4(transform.makeRotationFromEuler(angles));
  };
  const dust = new ShaderMaterial({
    uniforms: {
      ...uniforms,
      progress: { value: 0 },
      time: { value: 0 },
      pointScale: { value: 1 },
      markScale: { value: 1 },
      markRotation: { value: markRotation },
      previousMarkRotation: { value: previousMarkRotation },
      tint: { value: new Color(motion.tint) },
    },
    vertexShader: `
      const float TAU = 6.2831853;
      attribute vec3 origin;
      attribute vec3 surfaceNormal;
      attribute float seed;
      uniform float progress;
      uniform float time;
      uniform float pointScale;
      uniform float markScale;
      uniform float targetScale;
      uniform vec4 wakePaths[${wakeSegments}];
      uniform vec3 wakeShape[${wakeSegments}];
      uniform vec4 wakeBounds;
      uniform int wakeCount;
      uniform float aspect;
      uniform mat3 markRotation;
      uniform mat3 previousMarkRotation;
      varying vec2 tail;
      varying float coreSize;
      varying float intensity;
      varying float alpha;

      ${motion.path}

      float easeTravel(float phase) {
        return smoothstep(-0.14 + 0.35 * seed, 0.53 + 0.47 * seed, phase);
      }

      void main() {
        bool forming = progress < 1.0;
        float travel = 1.0;
        float arrivalAlpha = 1.0;
        vec3 point = markRotation * position * targetScale;
        if (forming) {
          float arrival = fract(seed * 93.47);
          arrivalAlpha = smoothstep(arrival - 0.08, arrival + 0.08, 0.14 + 0.94 * progress);
          if (arrivalAlpha <= 0.001) {
            gl_Position = vec4(2.0, 2.0, 2.0, 1.0);
            gl_PointSize = 1.0;
            return;
          }
          travel = easeTravel(progress);
          point = incoming(point, origin, travel, time);
        }
        vec4 view = modelViewMatrix * vec4(point, 1.0);
        gl_Position = projectionMatrix * view;
        if (wakeCount > 0) {
          vec2 screenAspect = vec2(aspect, 1.0);
          vec2 screen = gl_Position.xy / gl_Position.w * screenAspect;
          if (all(greaterThanEqual(screen, wakeBounds.xy)) && all(lessThanEqual(screen, wakeBounds.zw))) {
            vec2 displacement = vec2(0.0);
            float overlap = 0.0;
            for (int i = 0; i < wakeCount; i++) {
              vec2 direction = wakePaths[i].zw;
              vec2 side = vec2(-direction.y, direction.x);
              vec2 relative = screen - wakePaths[i].xy;
              float along = dot(relative, direction);
              float endDistance = (along - clamp(along, 0.0, wakeShape[i].x)) / ${wakeCap};
              float across = dot(relative, side) * wakeShape[i].y;
              float distanceSquared = across * across + endDistance * endDistance;
              if (distanceSquared >= 2.25) continue;
              float falloff = 1.0 - distanceSquared / 2.25;
              float profile = falloff * falloff * falloff * wakeShape[i].z;
              vec2 flow = direction * (0.079 - 0.038 * across * across) + side * 0.173 * across;
              displacement += flow * profile;
              overlap += profile;
            }
            gl_Position.xy += displacement / (screenAspect * max(1.0, overlap)) * gl_Position.w;
          }
        }

        float spark = seed * seed * seed;
        float size = (0.012 + 0.012 * seed + 0.011 * spark) * (0.78 + 0.22 * travel) * pointScale * markScale / -view.z;
        size *= mix(1.0, sqrt(targetScale), travel);
        float trail = 0.0;
        vec2 direction = vec2(0.0);
        if (seed > 0.935 && forming) {
          float before = easeTravel(progress - ${trailSeconds} / ${particleGatherEnd});
          vec3 earlier = incoming(previousMarkRotation * position * targetScale, origin, before, time - ${trailSeconds});
          vec4 previous = modelViewMatrix * vec4(earlier, 1.0);
          vec2 delta = (view.xy / -view.z - previous.xy / -previous.z) * pointScale;
          float speed = length(delta);
          direction = delta / max(speed, 0.001);
          trail = min(speed * ${motion.trail.toFixed(2)}, 8.0) * (1.0 - travel);
        }
        gl_PointSize = max(1.0, size + 2.0 * trail);
        tail = -direction * trail / gl_PointSize;
        coreSize = 0.47 * max(size / gl_PointSize, 0.065);

        vec3 normal = normalize(normalMatrix * markRotation * surfaceNormal);
        float light = max(dot(normal, vec3(-0.38, 0.46, 0.80)), 0.0);
        float rim = 1.0 - abs(normal.z);
        intensity = mix(0.13 + 0.55 * spark, 0.24 + 0.60 * light + 0.15 * rim, travel);
        alpha = mix(0.23 + 0.64 * spark, 0.64 + 0.36 * seed, travel);
        alpha *= arrivalAlpha;
      }
    `,
    fragmentShader: `
      uniform vec3 tint;
      varying vec2 tail;
      varying float coreSize;
      varying float intensity;
      varying float alpha;

      void main() {
        vec2 offset = (gl_PointCoord - 0.5) * vec2(1.0, -1.0);
        float lengthSquared = dot(tail, tail);
        float t = 0.0;
        if (lengthSquared > 0.000001) {
          t = clamp(dot(offset, tail) / lengthSquared, 0.0, 1.0);
          offset -= tail * t;
        }
        float ink = 1.0 - smoothstep(coreSize * 0.30, coreSize, length(offset));
        vec3 color = mix(tint * 0.52, vec3(0.88, 1.0, 0.95), intensity);
        gl_FragColor = vec4(color, ink * alpha * (1.0 - t * 0.78));
        #include <colorspace_fragment>
      }
    `,
    transparent: true,
    depthWrite: false,
  });
  const particles = new Points(cloud, dust);
  particles.frustumCulled = false;
  group.add(particles);

  return (time: number, pointScale: number) => {
    const progress = Math.min(1, time / particleGatherEnd);
    const gatherScale = 0.92 + 0.08 * smooth(0, particleGatherEnd, time);

    turnMark(markRotation, time);
    if (progress < 1)
      turnMark(previousMarkRotation, Math.max(0, time - trailSeconds));
    group.scale.setScalar(gatherScale);
    dust.uniforms.progress.value = progress;
    dust.uniforms.time.value = time;
    dust.uniforms.pointScale.value = pointScale;
    dust.uniforms.markScale.value = gatherScale;
  };
}

function makeScan(group: Group) {
  const geometry = createMark();
  const normal = new Vector3(-0.42, 0.91, 0).normalize();
  const sweep = new Plane();
  const bandTop = new Plane();
  const bandBottom = new Plane();
  const solid = new Mesh(
    geometry,
    new MeshStandardMaterial({
      color: 0xafc4c0,
      metalness: 0.71,
      roughness: 0.22,
      clippingPlanes: [sweep],
    }),
  );
  const band = new Mesh(
    geometry,
    new MeshBasicMaterial({
      color: 0x83ffba,
      transparent: true,
      opacity: 0.9,
      depthWrite: false,
      clippingPlanes: [bandTop, bandBottom],
      toneMapped: false,
    }),
  );
  const outline = new LineSegments(
    new EdgesGeometry(geometry, 24),
    new LineBasicMaterial({
      color: 0x90c5aa,
      opacity: 0.55,
      transparent: true,
      depthWrite: false,
    }),
  );
  outline.scale.setScalar(1.003);
  band.scale.setScalar(1.006);
  group.add(solid, band, outline);

  return (time: number) => {
    const progress = smooth(0.35, 3.3, time);
    const offset = 1.65 - progress * 3.3;
    group.rotation.set(
      -0.21 + (1 - progress) * 0.62,
      -0.19 - (1 - progress) * 0.96 + Math.sin(time * 1.55) * 0.18,
      0.22 * (1 - progress),
    );
    group.updateMatrixWorld(true);
    sweep.set(normal, -offset).applyMatrix4(group.matrixWorld);
    bandBottom.set(normal, -offset + 0.065).applyMatrix4(group.matrixWorld);
    bandTop
      .set(normal, -offset - 0.035)
      .negate()
      .applyMatrix4(group.matrixWorld);
    outline.material.opacity = 0.56 * (1 - smooth(2.05, 3.35, time));
    outline.visible = outline.material.opacity > 0;
    band.visible = progress > 0 && progress < 1;
  };
}

export function createIntroScene(
  canvas: HTMLCanvasElement,
  variant: IntroVariant,
  loop: boolean,
) {
  const particleVariant = isParticleVariant(variant);
  // Particle edges are antialiased by the sprite shader.
  const renderer = new WebGLRenderer({
    canvas,
    antialias: !particleVariant,
    alpha: true,
  });
  const scene = new Scene();
  const group = new Group();
  const camera = new PerspectiveCamera(35, 1, 0.1, 30);
  const particleUniforms = createParticleUniforms();
  const strokes = Array.from({ length: wakeSegments }, () => ({
    path: new Vector4(),
    time: -1,
    strength: 0,
  }));
  const lastPointer = new Vector2();
  let pointerStarted = false;
  let lastPointerTime = 0;
  let nextWake = 0;
  let previousFrame = 0;
  let wakeExpiresAt = 0;
  let previousOpacity = -1;
  const geometries = new Set<BufferGeometry>();
  const materials = new Set<Material>();
  let environment: WebGLRenderTarget | undefined;
  let glyphAtlas: CanvasTexture | undefined;

  const updateWake = (time: number) => {
    if (time >= wakeExpiresAt) {
      particleUniforms.wakeCount.value = 0;
      return;
    }
    const aspect = particleUniforms.aspect.value;
    let count = 0;
    let left = Infinity;
    let bottom = Infinity;
    let right = -Infinity;
    let top = -Infinity;
    for (const { path, time: started, strength } of strokes) {
      const age = time - started;
      if (age < 0 || age >= wakeLifetime) continue;
      const dx = (path.z - path.x) * aspect;
      const dy = path.w - path.y;
      const length = Math.hypot(dx, dy);
      if (length === 0) continue;
      const xDirection = dx / length;
      const yDirection = dy / length;
      const x = path.x * aspect + xDirection * 0.052 * age;
      const y = path.y + yDirection * 0.052 * age;
      const width = 0.066 + 0.072 * age;
      const reach = 1.5 * Math.max(width, wakeCap);
      particleUniforms.wakePaths.value[count].set(x, y, xDirection, yDirection);
      particleUniforms.wakeShape.value[count].set(
        length,
        1 / width,
        strength * (1 - smooth(0.025, wakeLifetime, age)),
      );
      left = Math.min(left, Math.min(x, x + dx) - reach);
      bottom = Math.min(bottom, Math.min(y, y + dy) - reach);
      right = Math.max(right, Math.max(x, x + dx) + reach);
      top = Math.max(top, Math.max(y, y + dy) + reach);
      count++;
    }
    if (count) particleUniforms.wakeBounds.value.set(left, bottom, right, top);
    particleUniforms.wakeCount.value = count;
  };

  const dispose = () => {
    scene.traverse((object) => {
      if (
        object instanceof Mesh ||
        object instanceof LineSegments ||
        object instanceof Points
      ) {
        geometries.add(object.geometry);
        for (const material of [object.material].flat())
          materials.add(material);
      }
    });
    for (const geometry of geometries) geometry.dispose();
    for (const material of materials) material.dispose();
    glyphAtlas?.dispose();
    environment?.dispose();
    renderer.dispose();
    renderer.forceContextLoss();
  };

  try {
    renderer.localClippingEnabled = variant === "scan";
    renderer.toneMapping = NeutralToneMapping;
    renderer.toneMappingExposure = 0.94;
    scene.add(group);
    camera.position.z = 6.7;

    let animate: (time: number, pointScale: number) => void;
    switch (variant) {
      case "assembly":
        glyphAtlas = createGlyphAtlas();
        animate = makeAssembly(group, glyphAtlas);
        break;
      case "scan": {
        const room = new RoomEnvironment();
        const pmrem = new PMREMGenerator(renderer);
        try {
          environment = pmrem.fromScene(room, 0.04);
          scene.environment = environment.texture;
          scene.environmentIntensity = 0.74;
          scene.environmentRotation.set(0.4, 0.8, 0.15);
        } finally {
          pmrem.dispose();
          room.dispose();
        }
        const key = new DirectionalLight(0xf3fff9, 2.55);
        key.position.set(-3, 6, 5);
        const rim = new DirectionalLight(0xa1ffcc, 1.25);
        rim.position.set(4, -2, -3);
        scene.add(key, rim);
        animate = makeScan(group);
        break;
      }
      default:
        animate = makeParticles(group, variant, particleUniforms);
    }

    const duration = particleVariant ? particleLoopSeconds : loopSeconds;
    let pointScale = 1;
    let sceneWidth = 0;
    let sceneHeight = 0;
    let scenePixelRatio = 0;

    return {
      movePointer(x: number, y: number) {
        const elapsed = previousFrame - lastPointerTime;
        if (!pointerStarted || elapsed < 0 || elapsed > 0.18) {
          lastPointer.set(x, y);
          lastPointerTime = previousFrame;
          pointerStarted = true;
          return;
        }
        const dx = x - lastPointer.x;
        const dy = y - lastPointer.y;
        const distance = Math.hypot(dx * particleUniforms.aspect.value, dy);
        if (elapsed < 0.033 || distance < 0.014) return;

        const span = Math.min(1, 0.36 / distance);
        const stroke = strokes[nextWake];
        stroke.path.set(x - dx * span, y - dy * span, x, y);
        stroke.time = previousFrame;
        stroke.strength = Math.min(1, 0.42 + (0.27 * distance) / elapsed);
        wakeExpiresAt = previousFrame + wakeLifetime;
        nextWake = (nextWake + 1) % wakeSegments;
        lastPointer.set(x, y);
        lastPointerTime = previousFrame;
      },
      clearPointer() {
        pointerStarted = false;
      },
      resize(width: number, height: number) {
        const pixelRatio = Math.min(window.devicePixelRatio, 1.5);
        if (
          width === sceneWidth &&
          height === sceneHeight &&
          pixelRatio === scenePixelRatio
        )
          return;
        sceneWidth = width;
        sceneHeight = height;
        scenePixelRatio = pixelRatio;
        const aspect = width / height;
        camera.aspect = aspect;
        camera.zoom = Math.min(1.28, aspect * 1.22);
        if (!loop)
          camera.setViewOffset(width, height, 0, height * 0.08, width, height);
        camera.updateProjectionMatrix();
        renderer.setDrawingBufferSize(width, height, pixelRatio);
        pointScale =
          (pixelRatio * height * camera.projectionMatrix.elements[5]) / 2;
        particleUniforms.aspect.value = aspect;
        if (!loop) {
          const projectedMark =
            ((1080 / 480) * pointScale) / (pixelRatio * camera.position.z);
          const welcomeMark = Math.min(280, width * 0.34);
          particleUniforms.targetScale.value = Math.min(
            0.69,
            welcomeMark / projectedMark,
          );
        }
      },
      draw(seconds: number) {
        previousFrame = seconds;
        const time = loop ? seconds % duration : seconds;
        if (!loop) updateWake(time);
        animate(time, pointScale);
        const exit = loop ? 1 - smooth(duration - 0.68, duration, time) : 1;
        const fade = smooth(0, 0.22, time) * exit;
        if (fade !== previousOpacity) {
          canvas.style.opacity = String(fade);
          previousOpacity = fade;
        }
        renderer.render(scene, camera);
        return Math.min(time / duration, 1);
      },
      dispose,
    };
  } catch (error) {
    dispose();
    throw error;
  }
}
