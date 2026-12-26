"use client";

import { getRiskMeta } from "@/lib/utils";

interface TrustGaugeProps {
  score: number;
  size?: number;
  strokeWidth?: number;
  showLabel?: boolean;
  confidence?: number;
}

export function TrustGauge({
  score,
  size = 160,
  strokeWidth = 12,
  showLabel = true,
  confidence,
}: TrustGaugeProps) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const meta = getRiskMeta(clamped);
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <div
        className="relative flex items-center justify-center"
        style={{ width: size, height: size }}
      >
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="-rotate-90"
          role="img"
          aria-label={`Trust score ${clamped} out of 100, ${meta.level}`}
        >
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.14)"
            strokeWidth={strokeWidth}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={meta.color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            style={{
              transition: "stroke-dashoffset 700ms cubic-bezier(0.22, 1, 0.36, 1)",
              filter: `drop-shadow(0 0 8px ${meta.color}55)`,
            }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
          <span
            className="font-mono font-bold tracking-tight text-white leading-none"
            style={{ fontSize: size * 0.27 }}
          >
            {clamped}
          </span>
          <span className="mt-1 text-[10px] font-medium uppercase tracking-widest text-slate-400">
            / 100
          </span>
        </div>
      </div>

      {showLabel && (
        <div className="mt-3 flex flex-col items-center gap-1.5">
          <span
            className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-semibold tracking-wide ${meta.bgClass} ${meta.textClass} ${meta.borderClass}`}
          >
            {meta.level}
          </span>
          {typeof confidence === "number" && (
            <span className="text-xs text-slate-400">
              Confidence:{" "}
              <span className="font-mono font-semibold text-slate-200">{confidence}%</span>
            </span>
          )}
        </div>
      )}
    </div>
  );
}
