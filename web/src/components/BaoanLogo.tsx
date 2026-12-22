import React from 'react'

interface BaoanLogoProps {
  size?: number
  monochrome?: boolean
  className?: string
}

export function BaoanLogo({ size = 18, monochrome = false, className }: BaoanLogoProps) {
  const accent = monochrome ? 'currentColor' : 'var(--accent, #10b981)'
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M28.5 8H17.5L8 17.5V46.5L17.5 56H28.5V48H20.8L16 43.2V20.8L20.8 16H28.5V8Z"
        fill="currentColor"
      />
      <path
        d="M35.5 8H46.5L56 17.5V46.5L46.5 56H35.5V48H43.2L48 43.2V20.8L43.2 16H35.5V8Z"
        fill="currentColor"
      />
      <path d="M22 22.5H42V34.5L32 44.5L22 34.5V22.5Z" fill={accent} />
    </svg>
  )
}
