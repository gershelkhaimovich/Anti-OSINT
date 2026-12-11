import React from 'react';

/** Логотип Anti-OSINT: геометрическая ящерица на тёмно-зелёном фоне. */
const Logo = ({ size = 36 }) => (
  <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label="Anti-OSINT">
    <rect width="64" height="64" rx="14" fill="#1E3203" />
    <g fill="none" stroke="#9DE67A" strokeLinecap="round" strokeLinejoin="round">
      <path d="M29.5 21.5 L23 21 L21 15.5" strokeWidth="3.4" />
      <path d="M37.5 27 L43.5 28.5 L44.5 34" strokeWidth="3.4" />
      <path d="M30 38.5 L23.5 39.5 L21.5 45" strokeWidth="3.4" />
      <path d="M36 44.5 L42 44 L44 49.5" strokeWidth="3.4" />
      <path d="M40 15 C 26 15, 24 27, 33 31 S 41 45, 30 49" strokeWidth="7.5" />
      <path d="M30 49 C 24 52.5, 19 55, 12 55" strokeWidth="4.2" />
    </g>
    <path d="M38 9.5 Q 52 9 54 15 Q 52 21 38 20.5 Z" fill="#9DE67A" />
    <rect x="45" y="12.6" width="3.2" height="3.2" transform="rotate(45 46.6 14.2)" fill="#1E3203" />
  </svg>
);

export default Logo;
