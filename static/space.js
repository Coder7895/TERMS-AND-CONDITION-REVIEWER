(() => {
  "use strict";

  const canvas = document.getElementById("space-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) return;

  const prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let targetTiltX = 0;
  let targetTiltY = 0;
  let tiltX = 0;
  let tiltY = 0;

  const PARTICLE_COUNT = 220;
  const MAX_DEPTH = 1200;
  const FOV = 420;
  const SPEED = 1.15;

  // Pure black void with mostly subtle starlight dust + a pinch of yellow & green particles
  function pickParticleStyle() {
    const roll = Math.random();
    if (roll < 0.14) {
      // Pinch of green
      return { r: 52, g: 211, b: 153, glow: true, baseAlpha: 0.9 };
    }
    if (roll < 0.28) {
      // Pinch of yellow
      return { r: 250, g: 204, b: 21, glow: true, baseAlpha: 0.9 };
    }
    // Deep-space faint neutral dust
    const v = 180 + Math.floor(Math.random() * 65);
    return { r: v, g: v + 5, b: Math.min(255, v + 15), glow: false, baseAlpha: 0.55 };
  }

  const particles = Array.from({ length: PARTICLE_COUNT }, () => {
    const style = pickParticleStyle();
    return {
      x: (Math.random() - 0.5) * 2200,
      y: (Math.random() - 0.5) * 1600,
      z: Math.random() * MAX_DEPTH + 40,
      pz: MAX_DEPTH,
      size: style.glow ? 1.5 + Math.random() * 1.4 : 0.8 + Math.random() * 1.1,
      style,
    };
  });

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function resetParticle(p) {
    p.x = (Math.random() - 0.5) * 2200;
    p.y = (Math.random() - 0.5) * 1600;
    p.z = MAX_DEPTH;
    p.pz = MAX_DEPTH;
  }

  function renderFrame(animate) {
    // Pure black space background
    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, width, height);

    const cx = width * 0.5;
    const cy = height * 0.5;

    tiltX += (targetTiltX - tiltX) * 0.05;
    tiltY += (targetTiltY - tiltY) * 0.05;

    for (let i = 0; i < particles.length; i += 1) {
      const p = particles[i];
      p.pz = p.z;
      if (animate) {
        p.z -= SPEED;
        if (p.z <= 25) {
          resetParticle(p);
          continue;
        }
      }

      const scale = FOV / p.z;
      const sx = cx + (p.x + tiltX * (MAX_DEPTH - p.z) * 0.08) * scale;
      const sy = cy + (p.y + tiltY * (MAX_DEPTH - p.z) * 0.08) * scale;

      if (sx < -40 || sx > width + 40 || sy < -40 || sy > height + 40) {
        if (animate && p.z < 120) resetParticle(p);
        continue;
      }

      const depthFactor = 1 - p.z / MAX_DEPTH;
      const alpha = Math.max(0.08, Math.min(1, depthFactor * p.style.baseAlpha));
      const radius = Math.max(0.4, p.size * scale * 0.65);

      if (p.style.glow && radius > 0.9) {
        const glowRadius = radius * 4.2;
        const grad = ctx.createRadialGradient(sx, sy, 0, sx, sy, glowRadius);
        grad.addColorStop(0, `rgba(${p.style.r}, ${p.style.g}, ${p.style.b}, ${(alpha * 0.55).toFixed(3)})`);
        grad.addColorStop(1, `rgba(${p.style.r}, ${p.style.g}, ${p.style.b}, 0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(sx, sy, glowRadius, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.fillStyle = `rgba(${p.style.r}, ${p.style.g}, ${p.style.b}, ${alpha.toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(sx, sy, radius, 0, Math.PI * 2);
      ctx.fill();
    }

    if (animate) {
      requestAnimationFrame(() => renderFrame(true));
    }
  }

  window.addEventListener("resize", () => {
    resize();
    if (prefersReduced) renderFrame(false);
  });

  window.addEventListener(
    "pointermove",
    (e) => {
      if (prefersReduced) return;
      targetTiltX = ((e.clientX / Math.max(1, width)) - 0.5) * 1.4;
      targetTiltY = ((e.clientY / Math.max(1, height)) - 0.5) * 1.4;
    },
    { passive: true }
  );

  resize();
  renderFrame(!prefersReduced);
})();
