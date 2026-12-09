'use client'

import { Check, Copy } from 'lucide-react'
import { useState } from 'react'

/** A command block in PC's terminal style, with a copy button. A line that starts with a space continues the one before. */
export function Terminal({ lines }: { lines: string[] }) {
  const [copied, setCopied] = useState(false)
  const copy = () => {
    navigator.clipboard
      ?.writeText(lines.join('\n'))
      .then(() => {
        setCopied(true)
        setTimeout(() => setCopied(false), 1500)
      })
      .catch(() => {})
  }
  return (
    <div className="terminal">
      <div className="terminal-bar">
        <i className="dot r" />
        <i className="dot y" />
        <i className="dot g" />
        <button type="button" onClick={copy} className="copy">
          {copied ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />} {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre>
        {lines.map((l, i) => (
          <div key={i}>
            {l.startsWith(' ') ? l : (
              <>
                <span className="prompt">$</span> {l}
              </>
            )}
          </div>
        ))}
      </pre>
    </div>
  )
}
