"use client";

import React from "react";

interface RiskGaugeProps {
  score: number; // 0.0 - 1.0
  label: string;
}

export function RiskGauge({ score, label }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(1, score));
  const pct = Math.round(clamped * 100);
  const radius = 42;
  const halfCircumference = Math.PI * radius;
  const strokeOffset = halfCircumference * (1 - clamped);

  const strokeColor =
    pct >= 60 ? "#EF4444" : pct >= 30 ? "#F59E0B" : "#10B981";
  const textColor =
    pct >= 60
      ? "text-red-400"
      : pct >= 30
      ? "text-amber-400"
      : "text-emerald-400";

  return (
    <div
      className="flex flex-col items-center justify-center"
      role="meter"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct}
    >
      <svg
        viewBox="0 0 110 66"
        className="w-32 h-20 overflow-visible"
        aria-hidden="true"
      >
        <path
          d="M 13 56 A 42 42 0 0 1 97 56"
          fill="none"
          stroke="#1E293B"
          strokeWidth="8"
          strokeLinecap="round"
        />
        <path
          d="M 13 56 A 42 42 0 0 1 97 56"
          fill="none"
          stroke={strokeColor}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={halfCircumference}
          strokeDashoffset={strokeOffset}
          className="transition-all duration-500 ease-out"
        />
      </svg>
      <div className="-mt-6 text-center">
        <div className={`font-mono text-xl font-bold tabular-nums ${textColor}`}>
          {pct}%
        </div>
        <div className="text-[11px] text-slate-400 mt-0.5">{label}</div>
      </div>
    </div>
  );
}
