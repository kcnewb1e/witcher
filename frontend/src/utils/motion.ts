import { animate, createSpring, stagger, type JSAnimation, type TargetsParam } from "animejs";

/** Return true when the user or OS requests reduced motion. */
export function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** Scale duration down to 0 when reduced motion is preferred. */
export function motionDuration(ms: number): number {
  return prefersReducedMotion() ? 0 : ms;
}

/** Reusable crisp tactical spring curve. */
export function tacticalSpring(stiffness = 220, damping = 20) {
  return createSpring({ stiffness, damping, mass: 1 });
}

/** Gently animate a list of UI elements with a hard cap on staggered items so large lists stay 60fps. */
export function animateStaggerIn(
  container: ParentNode | null,
  selector: string,
  options?: { maxItems?: number; duration?: number; stepMs?: number; y?: number; x?: number }
): () => void {
  if (!container || prefersReducedMotion()) return () => {};
  const nodes = Array.from(container.querySelectorAll(selector)).slice(0, options?.maxItems ?? 16);
  if (nodes.length === 0) return () => {};

  const anim = animate(nodes as TargetsParam, {
    opacity: [0, 1],
    translateY: options?.y !== undefined ? [options.y, 0] : [6, 0],
    translateX: options?.x !== undefined ? [options.x, 0] : 0,
    duration: options?.duration ?? 210,
    delay: stagger(options?.stepMs ?? 24),
    ease: "outExpo",
  });
  return () => {
    anim.pause();
  };
}

/** Slide-in entrance for right side drawer. */
export function animateDrawerIn(el: HTMLElement | null): () => void {
  if (!el || prefersReducedMotion()) return () => {};
  const anim = animate(el, {
    opacity: [0.25, 1],
    translateX: [28, 0],
    duration: 240,
    ease: "outExpo",
  });
  return () => anim.pause();
}

/** Scale-and-fade entrance for centered modals and backdrop. */
export function animateModalIn(backdrop: HTMLElement | null, panel: HTMLElement | null): () => void {
  if (prefersReducedMotion()) return () => {};
  const running: JSAnimation[] = [];
  if (backdrop) {
    running.push(animate(backdrop, { opacity: [0, 1], duration: 160, ease: "outQuad" }));
  }
  if (panel) {
    running.push(
      animate(panel, {
        opacity: [0, 1],
        scale: [0.96, 1],
        translateY: [8, 0],
        duration: 220,
        ease: "outExpo",
      })
    );
  }
  return () => running.forEach((a) => a.pause());
}

/** Animate horizontal readiness bar width and optional numeric counter text. */
export function animateReadinessMeter(
  barEl: HTMLElement | null,
  numEl: HTMLElement | null,
  targetPct: number
): () => void {
  const clamped = Math.max(0, Math.min(100, Math.round(targetPct)));
  if (prefersReducedMotion()) {
    if (barEl) barEl.style.width = `${clamped}%`;
    if (numEl) numEl.textContent = `${clamped}%`;
    return () => {};
  }

  const running: JSAnimation[] = [];
  if (barEl) {
    running.push(
      animate(barEl, {
        width: [`0%`, `${clamped}%`],
        duration: 520,
        ease: "outExpo",
      })
    );
  }
  if (numEl) {
    const proxy = { val: 0 };
    running.push(
      animate(proxy, {
        val: clamped,
        duration: 520,
        ease: "outExpo",
        onUpdate: () => {
          numEl.textContent = `${Math.round(proxy.val)}%`;
        },
      })
    );
  }
  return () => running.forEach((a) => a.pause());
}
