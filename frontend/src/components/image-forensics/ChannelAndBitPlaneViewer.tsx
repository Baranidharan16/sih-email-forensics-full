import React, { useState } from "react";
import { Layers } from "lucide-react";
import type { VisualArtifacts } from "../../api/imageForensics";

interface Props {
  visuals?: VisualArtifacts | null;
}

export const ChannelAndBitPlaneViewer: React.FC<Props> = ({ visuals }) => {
  const [tab, setTab] = useState<"rgb" | "bitplanes">("rgb");

  if (!visuals) return null;

  return (
    <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Layers className="h-5 w-5 text-indigo-400" />
          <h2 className="text-base font-semibold text-slate-100">
            RGB Channels & Bit-Plane Decomposition
          </h2>
        </div>
        <div className="flex rounded-lg border border-slate-700 bg-slate-950 p-1 text-xs">
          <button
            type="button"
            onClick={() => setTab("rgb")}
            className={`rounded-md px-3 py-1 font-medium transition ${
              tab === "rgb"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            RGB Channels
          </button>
          <button
            type="button"
            onClick={() => setTab("bitplanes")}
            className={`rounded-md px-3 py-1 font-medium transition ${
              tab === "bitplanes"
                ? "bg-indigo-600 text-white"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Bit-Planes (LSB / MSB)
          </button>
        </div>
      </div>

      {tab === "rgb" ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          {(["red", "green", "blue"] as const).map((ch) => (
            <div
              key={ch}
              className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-center"
            >
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                {ch} Channel
              </div>
              {visuals.rgb_channels[ch] ? (
                <img
                  src={visuals.rgb_channels[ch]}
                  alt={`${ch} channel`}
                  className="mx-auto max-h-48 rounded border border-slate-800 object-contain"
                />
              ) : (
                <div className="py-12 text-xs text-slate-500">Not available</div>
              )}
            </div>
          ))}
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            {[
              { key: "bit_0", label: "Bit-Plane 0 (LSB)" },
              { key: "bit_1", label: "Bit-Plane 1" },
              { key: "bit_7", label: "Bit-Plane 7 (MSB)" },
            ].map((bp) => (
              <div
                key={bp.key}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-center"
              >
                <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  {bp.label}
                </div>
                {visuals.bit_planes[bp.key] ? (
                  <img
                    src={visuals.bit_planes[bp.key]}
                    alt={bp.label}
                    className="mx-auto max-h-48 rounded border border-slate-800 object-contain"
                  />
                ) : (
                  <div className="py-12 text-xs text-slate-500">Not available</div>
                )}
              </div>
            ))}
          </div>

          {visuals.bit_plane_entropy.length > 0 && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Bit-Plane Shannon Entropy (Bits 0–7)
              </div>
              <div className="grid grid-cols-8 gap-2">
                {visuals.bit_plane_entropy.map((ent, idx) => (
                  <div key={idx} className="flex flex-col items-center gap-1">
                    <div className="flex h-20 w-full items-end rounded bg-slate-900 p-1">
                      <div
                        className="w-full rounded-sm bg-cyan-500/80"
                        style={{ height: `${Math.min(100, ent * 100)}%` }}
                      />
                    </div>
                    <span className="font-mono text-[11px] text-slate-400">B{idx}</span>
                    <span className="font-mono text-[10px] text-slate-300">{ent.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
