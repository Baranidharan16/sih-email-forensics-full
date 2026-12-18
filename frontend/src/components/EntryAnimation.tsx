import { useEffect, useRef, useState } from "react";
import type { CSSProperties } from "react";
import "./EntryAnimation.css";

const DEFAULT_STORAGE_KEY = "mailshield_entry_animation_seen";
const ANIMATION_DURATION_MS = 5000;
const RELEASE_POINTER_EVENTS_MS = 4200;

export interface EntryAnimationProps {
  /** Callback invoked when the 5-second animation finishes or is bypassed. */
  onComplete?: () => void;
  /** Session storage key used to play the intro once per browser tab session. */
  storageKey?: string;
  /** Force display regardless of sessionStorage (for isolated previews/testing). */
  forceShow?: boolean;
}

interface ParticleConfig {
  id: number;
  x: string;
  y: string;
  z: string;
  size: string;
  color: string;
  delay: string;
  dur: string;
}

/** Deterministic 3D radial particle field in alert-crimson, scarlet & crisp white. */
const PARTICLES: ParticleConfig[] = Array.from({ length: 28 }, (_, idx) => {
  const angle = (idx / 28) * Math.PI * 2 + (idx % 3) * 0.14;
  const radius = 155 + (idx % 4) * 54;
  const x = Math.round(Math.cos(angle) * radius);
  const y = Math.round(Math.sin(angle) * radius);
  const z = ((idx % 5) - 2) * 55;
  const palette = ["#ef4444", "#ffffff", "#dc2626", "#f87171"];
  const color = palette[idx % palette.length];
  return {
    id: idx,
    x: `${x}px`,
    y: `${y}px`,
    z: `${z}px`,
    size: `${color === "#ffffff" ? 2.2 : 2.5 + (idx % 3) * 0.7}px`,
    color,
    delay: `${(idx % 6) * 52}ms`,
    dur: `${980 + (idx % 4) * 85}ms`,
  };
});

/** Symmetrical forensic network trace paths around the central shield. */
const NETWORK_TRACES = [
  { d: "M 150 64 L 150 32 L 172 16", nx: 172, ny: 16, delayed: false },
  { d: "M 218 96 L 252 72 L 274 72", nx: 274, ny: 72, delayed: true },
  { d: "M 224 156 L 266 156 L 284 174", nx: 284, ny: 174, delayed: false },
  { d: "M 204 216 L 236 246 L 258 246", nx: 258, ny: 246, delayed: true },
  { d: "M 150 236 L 150 268 L 128 284", nx: 128, ny: 284, delayed: false },
  { d: "M 96 216 L 64 246 L 42 246", nx: 42, ny: 246, delayed: true },
  { d: "M 76 156 L 34 156 L 16 138", nx: 16, ny: 138, delayed: false },
  { d: "M 82 96 L 48 72 L 26 72", nx: 26, ny: 72, delayed: true },
];

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function readSessionSeen(key: string): boolean {
  try {
    return window.sessionStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}

function markSessionSeen(key: string): void {
  try {
    window.sessionStorage.setItem(key, "1");
  } catch {
    // Ignore storage restriction errors (e.g., private browsing policies).
  }
}

export default function EntryAnimation({
  onComplete,
  storageKey = DEFAULT_STORAGE_KEY,
  forceShow = false,
}: EntryAnimationProps) {
  const [visible, setVisible] = useState<boolean>(() => {
    if (prefersReducedMotion()) return false;
    if (forceShow) return true;
    return !readSessionSeen(storageKey);
  });
  const [releasing, setReleasing] = useState(false);
  const completedRef = useRef(false);
  const onCompleteRef = useRef(onComplete);

  useEffect(() => {
    onCompleteRef.current = onComplete;
  }, [onComplete]);

  useEffect(() => {
    if (!visible) {
      if (!completedRef.current) {
        completedRef.current = true;
        if (!forceShow) {
          markSessionSeen(storageKey);
        }
        onCompleteRef.current?.();
      }
      return;
    }

    if (!forceShow) {
      markSessionSeen(storageKey);
    }

    const releaseTimer = window.setTimeout(() => {
      setReleasing(true);
    }, RELEASE_POINTER_EVENTS_MS);

    const endTimer = window.setTimeout(() => {
      completedRef.current = true;
      setVisible(false);
      onCompleteRef.current?.();
    }, ANIMATION_DURATION_MS);

    let mediaQuery: MediaQueryList | null = null;
    const handleMotionChange = (event: MediaQueryListEvent) => {
      if (event.matches) {
        window.clearTimeout(releaseTimer);
        window.clearTimeout(endTimer);
        completedRef.current = true;
        setVisible(false);
        onCompleteRef.current?.();
      }
    };

    if (typeof window.matchMedia === "function") {
      mediaQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
      mediaQuery.addEventListener("change", handleMotionChange);
    }

    return () => {
      window.clearTimeout(releaseTimer);
      window.clearTimeout(endTimer);
      mediaQuery?.removeEventListener("change", handleMotionChange);
    };
  }, [visible, forceShow, storageKey]);

  if (!visible) {
    return null;
  }

  return (
    <div
      className={`ms-entry-overlay${releasing ? " ms-entry-overlay--releasing" : ""}`}
      aria-hidden="true"
      data-testid="mailshield-entry-animation"
    >
      {/* 0.0-1.0s: Digital grid, 3D perspective cyber floor & ambient radial light */}
      <div className="ms-entry-grid" />
      <div className="ms-entry-grid-3d" />
      <div className="ms-entry-ambient-glow" />

      {/* 0.0-1.0s: Converging 3D crimson & white particles */}
      <div className="ms-entry-particles">
        {PARTICLES.map((p) => {
          const style = {
            "--ms-x": p.x,
            "--ms-y": p.y,
            "--ms-z": p.z,
            "--ms-size": p.size,
            "--ms-color": p.color,
            "--ms-delay": p.delay,
            "--ms-dur": p.dur,
          } as CSSProperties;
          return <span key={p.id} className="ms-entry-particle" style={style} />;
        })}
      </div>

      {/* 0.0-1.0s: Subtle 3D tilted & frontal expanding radar waves */}
      <div className="ms-entry-radar-layer">
        <span className="ms-entry-radar-wave ms-entry-radar-wave--1" />
        <span className="ms-entry-radar-wave ms-entry-radar-wave--2" />
        <span className="ms-entry-radar-wave ms-entry-radar-wave--3" />
      </div>

      {/* Central Cinematic 3D Stage */}
      <div className="ms-entry-stage">
        <div className="ms-entry-emblem-wrap">
          {/* 2.0-3.0s: Soft crimson & white security glow */}
          <div className="ms-entry-core-glow" />

          {/* 2.0-3.0s: 3D Gyroscopic orbital scanner planes */}
          <div className="ms-entry-gyro-stage">
            <div className="ms-entry-gyro-plane ms-entry-gyro-plane--a" />
            <div className="ms-entry-gyro-plane ms-entry-gyro-plane--b" />
          </div>

          {/* 2.0-3.0s: Forensic network traces & circular scanner */}
          <svg
            className="ms-entry-network-svg"
            viewBox="0 0 300 300"
            fill="none"
          >
            <defs>
              <linearGradient id="msEntryNetGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.88" />
                <stop offset="50%" stopColor="#f87171" stopOpacity="0.8" />
                <stop offset="100%" stopColor="#dc2626" stopOpacity="0.38" />
              </linearGradient>
              <linearGradient id="msEntryArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#ef4444" stopOpacity="0" />
                <stop offset="55%" stopColor="#ef4444" stopOpacity="0.9" />
                <stop offset="100%" stopColor="#ffffff" stopOpacity="1" />
              </linearGradient>
            </defs>

            {NETWORK_TRACES.map((trace, i) => (
              <g key={i}>
                <path
                  d={trace.d}
                  pathLength={100}
                  className={`ms-entry-net-line${trace.delayed ? " ms-entry-net-line--delayed" : ""}`}
                />
                <circle
                  cx={trace.nx}
                  cy={trace.ny}
                  r={2.5}
                  className={`ms-entry-net-node${trace.delayed ? " ms-entry-net-node--delayed" : ""}`}
                />
              </g>
            ))}

            <circle cx="150" cy="150" r="96" className="ms-entry-orbit-track" />
            <circle cx="150" cy="150" r="96" className="ms-entry-orbit-arc" />
          </svg>

          {/* 1.0-2.0s: 3D Security shield formation, white envelope & scanning beam */}
          <div className="ms-entry-shield-3d">
            <svg
              className="ms-entry-shield-svg"
              viewBox="0 0 120 132"
              fill="none"
            >
              <defs>
                <linearGradient id="msEntryShieldStrokeGrad" x1="15%" y1="0%" x2="85%" y2="100%">
                  <stop offset="0%" stopColor="#ffffff" />
                  <stop offset="35%" stopColor="#fca5a5" />
                  <stop offset="70%" stopColor="#ef4444" />
                  <stop offset="100%" stopColor="#b91c1c" />
                </linearGradient>
                <linearGradient id="msEntryShieldFillGrad" x1="50%" y1="0%" x2="50%" y2="100%">
                  <stop offset="0%" stopColor="#7f1d1d" stopOpacity="0.46" />
                  <stop offset="100%" stopColor="#14070a" stopOpacity="0.78" />
                </linearGradient>
                <linearGradient id="msEntryBeamGrad" x1="0%" y1="0%" x2="0%" y2="100%">
                  <stop offset="0%" stopColor="#ef4444" stopOpacity="0" />
                  <stop offset="65%" stopColor="#ef4444" stopOpacity="0.34" />
                  <stop offset="94%" stopColor="#fecaca" stopOpacity="0.95" />
                  <stop offset="100%" stopColor="#ffffff" stopOpacity="1" />
                </linearGradient>
                <linearGradient id="msEntrySheenGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#ffffff" stopOpacity="0" />
                  <stop offset="50%" stopColor="#ffffff" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
                </linearGradient>
                <clipPath id="msEntryShieldClip">
                  <path d="M60 12 L104 28 V63 C104 92 84 112 60 121 C36 112 16 92 16 63 V28 Z" />
                </clipPath>
              </defs>

              {/* Shield background & dual contour paths */}
              <path
                d="M60 10 L106 27 V63 C106 94 85 115 60 124 C35 115 14 94 14 63 V27 Z"
                className="ms-entry-shield-fill"
              />
              <path
                d="M60 10 L106 27 V63 C106 94 85 115 60 124 C35 115 14 94 14 63 V27 Z"
                pathLength={100}
                className="ms-entry-shield-outer"
              />
              <path
                d="M60 18 L98 32 V62 C98 88 80 106 60 114 C40 106 22 88 22 62 V32 Z"
                pathLength={100}
                className="ms-entry-shield-inner"
              />

              {/* Minimal white email envelope symbol inside shield */}
              <rect
                x="36"
                y="47"
                width="48"
                height="33"
                rx="3.5"
                className="ms-entry-envelope-fill"
              />
              <rect
                x="36"
                y="47"
                width="48"
                height="33"
                rx="3.5"
                pathLength={100}
                className="ms-entry-envelope-box"
              />
              <path
                d="M37.5 49.5 L60 66.5 L82.5 49.5"
                pathLength={100}
                className="ms-entry-envelope-flap"
              />

              {/* Scanning beam & specular sheen clipped to shield */}
              <g clipPath="url(#msEntryShieldClip)">
                <rect
                  x="14"
                  y="34"
                  width="92"
                  height="24"
                  fill="url(#msEntryBeamGrad)"
                  className="ms-entry-scan-beam"
                />
                <polygon
                  points="32,0 60,0 28,132 0,132"
                  fill="url(#msEntrySheenGrad)"
                  className="ms-entry-sheen"
                />
              </g>
            </svg>
          </div>
        </div>

        {/* 3.0-4.0s: Brand name & tagline reveal */}
        <div className="ms-entry-brand">
          <h1 className="ms-entry-title">
            <span className="ms-entry-title-mail">Mail</span>
            <span className="ms-entry-title-shield">Shield</span>
          </h1>
          <div className="ms-entry-divider" />
          <p className="ms-entry-tagline">Detect. Investigate. Protect.</p>
        </div>
      </div>
    </div>
  );
}
