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
              className={`inline-flex items-center mx-1 px-2 py-0.5 rounded-md font-mono text-xs font-semibold border transition-colors align-baseline ${
                isSelected
                  ? "bg-cyan-100 text-cyan-950 border-cyan-500 ring-1 ring-cyan-500/20"
                  : "bg-cyan-50 text-cyan-800 border-cyan-200 hover:bg-cyan-100"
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
