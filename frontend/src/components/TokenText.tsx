"use client";

import React from "react";

const TOKEN_SPLIT_RE =
  /(<(?:EG_NATIONAL_ID|SA_NATIONAL_ID|SA_IQAMA|AE_EMIRATES_ID|IBAN|AR_PHONE|CREDIT_CARD|EMAIL|AR_NAME)_\d+>)/g;

interface TokenTextProps {
  text: string;
  selectedToken?: string | null;
  onSelectToken?: (token: string) => void;
}

export function TokenText({
  text,
  selectedToken,
  onSelectToken,
}: TokenTextProps) {
  if (!text) return null;
  const parts = text.split(TOKEN_SPLIT_RE);

  return (
    <span className="whitespace-pre-wrap break-words leading-7">
      {parts.map((part, idx) => {
        if (idx % 2 === 1) {
          const isSelected = selectedToken === part;
          return (
            <button
              key={`${part}-${idx}`}
              type="button"
              dir="ltr"
              onClick={() => onSelectToken?.(part)}
              className={`inline-flex items-center mx-1 px-2 py-0.5 rounded font-mono text-xs font-medium border transition-colors align-baseline ${
                isSelected
                  ? "bg-cyan-500/30 text-cyan-100 border-cyan-400"
                  : "bg-cyan-500/15 text-cyan-300 border-cyan-500/35 hover:bg-cyan-500/25"
              }`}
            >
              {part}
            </button>
          );
        }
        return <React.Fragment key={idx}>{part}</React.Fragment>;
      })}
    </span>
  );
}
