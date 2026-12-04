import React from 'react';

interface BrandLogoProps {
  size?: number;
  className?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({ size = 32, className = '' }) => {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="xlabShieldStroke" x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#22d3ee" />
          <stop offset="55%" stopColor="#38bdf8" />
          <stop offset="100%" stopColor="#6366f1" />
        </linearGradient>
        <linearGradient id="xlabShieldFill" x1="32" y1="8" x2="32" y2="56" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f2942" stopOpacity="0.88" />
          <stop offset="100%" stopColor="#091326" stopOpacity="0.96" />
        </linearGradient>
      </defs>
      {/* Shield contour */}
      <path
        d="M32 6L52 13.5V30C52 43.2 43.2 53 32 58C20.8 53 12 43.2 12 30V13.5L32 6Z"
        fill="url(#xlabShieldFill)"
        stroke="url(#xlabShieldStroke)"
        strokeWidth="2.5"
        strokeLinejoin="round"
      />
      {/* Globe wireframe */}
      <circle cx="32" cy="30.5" r="11.5" stroke="#38bdf8" strokeOpacity="0.72" strokeWidth="1.5" />
      <ellipse cx="32" cy="30.5" rx="5.8" ry="11.5" stroke="#22d3ee" strokeOpacity="0.52" strokeWidth="1.2" />
      <path d="M20.8 30.5H43.2" stroke="#22d3ee" strokeOpacity="0.52" strokeWidth="1.2" />
      <path d="M22.5 25C26 26.8 38 26.8 41.5 25" stroke="#38bdf8" strokeOpacity="0.42" strokeWidth="1.1" />
      <path d="M22.5 36C26 34.2 38 34.2 41.5 36" stroke="#38bdf8" strokeOpacity="0.42" strokeWidth="1.1" />
      {/* Network threat trajectory & nodes */}
      <path d="M21 35.5Q31 20.5 43 25.5" stroke="#10b981" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="21" cy="35.5" r="2.3" fill="#ef4444" />
      <circle cx="43" cy="25.5" r="2.3" fill="#22d3ee" />
      <circle cx="32" cy="30.5" r="2" fill="#10b981" />
    </svg>
  );
};
