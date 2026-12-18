import React from "react";
import { CheckCircle2, Circle, Loader2, XCircle, Cpu } from "lucide-react";
import type { ProcessingEvent, StageStatus, VisualArtifacts } from "../../api/imageForensics";

export const PIPELINE_STAGES: { id: string; label: string; desc: string }[] = [
  { id: "image_ingestion", label: "Image Ingestion", desc: "Magic-byte signature & SHA-256" },
  { id: "pixel_grid_inspection", label: "Pixel-Grid Inspection", desc: "Spatial gradients & 16x16 matrix" },
  { id: "rgb_decomposition", label: "RGB Decomposition", desc: "Red, Green, Blue channel separation" },
  { id: "bit_plane_extraction", label: "Bit-Plane Extraction", desc: "LSB-to-MSB (0-7) plane slicing" },
  { id: "statistical_analysis", label: "Statistical Analysis", desc: "LSB balance & Shannon entropy" },
  { id: "metadata_inspection", label: "Metadata Inspection", desc: "EXIF tags & container headers" },
  { id: "embedded_content_scanning", label: "Embedded Content Scan", desc: "EOF trailing & polyglot signatures" },
  { id: "morse_analysis", label: "Morse Analysis", desc: "LSB/payload Morse pattern decoding" },
  { id: "forensic_classification", label: "Forensic Classification", desc: "Explainable risk & report synthesis" },
];

interface Props {
  events: ProcessingEvent[];
  currentStage?: string | null;
  visuals?: VisualArtifacts | null;
}

export const ForensicPipelineVisualizer: React.FC<Props> = ({
  events,
  currentStage,
  visuals,
}) => {
  const stageMap = new Map<string, ProcessingEvent>();
  for (const ev of events) {
    stageMap.set(ev.stage, ev);
  }

  const getStatus = (stageId: string): StageStatus => {
    const ev = stageMap.get(stageId);
    if (ev) return ev.status;
    if (currentStage === stageId) return "running";
    return "pending";
  };

  const gridColors = visuals?.pixel_grid_sample?.colors;

  return (
    <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg">
      <div className="mb-4 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Cpu className="h-5 w-5 text-cyan-400" />
          <h2 className="text-base font-semibold text-slate-100">
            Computer Vision Processing Pipeline
          </h2>
        </div>
        <span className="text-xs text-slate-400">
          Synchronized to live backend events
        </span>
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {/* Stage Checklist */}
        <div className="space-y-2 lg:col-span-2">
          {PIPELINE_STAGES.map((stage, idx) => {
            const st = getStatus(stage.id);
            const ev = stageMap.get(stage.id);
            return (
              <div
                key={stage.id}
                className={`flex items-center justify-between rounded-lg border px-3 py-2 text-sm transition-all ${
                  st === "running"
                    ? "border-cyan-500/60 bg-cyan-950/30 text-cyan-100"
                    : st === "completed"
                    ? "border-emerald-500/30 bg-emerald-950/20 text-slate-200"
                    : st === "failed"
                    ? "border-rose-500/50 bg-rose-950/30 text-rose-200"
                    : "border-slate-800 bg-slate-950/40 text-slate-400"
                }`}
              >
                <div className="flex items-center gap-3">
                  {st === "completed" ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  ) : st === "running" ? (
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
                  ) : st === "failed" ? (
                    <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                  ) : (
                    <Circle className="h-4 w-4 shrink-0 text-slate-600" />
                  )}
                  <div>
                    <div className="font-medium">
                      {idx + 1}. {stage.label}
                    </div>
                    <div className="text-xs text-slate-400">
                      {ev?.message || stage.desc}
                    </div>
                  </div>
                </div>
                {ev?.duration_ms != null && (
                  <span className="ml-2 shrink-0 rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                    {ev.duration_ms} ms
                  </span>
                )}
              </div>
            );
          })}
        </div>

        {/* Live Pixel-Grid Matrix Visualization */}
        <div className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <div>
            <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              16×16 Pixel-Grid Telemetry
            </div>
            {gridColors && gridColors.length > 0 ? (
              <div
                className="grid gap-0.5 rounded border border-slate-800 bg-slate-900 p-1"
                style={{ gridTemplateColumns: `repeat(${gridColors[0].length}, minmax(0, 1fr))` }}
              >
                {gridColors.flat().map((color, i) => (
                  <div
                    key={i}
                    className="aspect-square w-full rounded-[1px]"
                    style={{ backgroundColor: color }}
                  />
                ))}
              </div>
            ) : (
              <div className="flex h-48 items-center justify-center rounded border border-dashed border-slate-800 text-xs text-slate-500">
                Awaiting pixel-grid inspection...
              </div>
            )}
          </div>

          {visuals?.pixel_grid_sample?.mean_gradient_x != null && (
            <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
              <div className="rounded bg-slate-900 p-2">
                <div className="text-slate-400">Gradient X</div>
                <div className="font-mono text-cyan-300">
                  {visuals.pixel_grid_sample.mean_gradient_x}
                </div>
              </div>
              <div className="rounded bg-slate-900 p-2">
                <div className="text-slate-400">Gradient Y</div>
                <div className="font-mono text-cyan-300">
                  {visuals.pixel_grid_sample.mean_gradient_y}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
