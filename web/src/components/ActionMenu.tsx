import React, { useEffect, useId, useRef, useState } from 'react'
import { MoreHorizontal } from 'lucide-react'

export interface ActionMenuItem {
  id: string
  label: string
  icon?: React.ReactNode
  badge?: React.ReactNode
  onClick?: () => void
  href?: string
  download?: string
  disabled?: boolean
  danger?: boolean
  testId?: string
}

export interface ActionMenuGroup {
  label?: string
  items: ActionMenuItem[]
}

interface ActionMenuProps {
  groups: ActionMenuGroup[]
  ariaLabel?: string
  triggerTestId?: string
  className?: string
}

export function ActionMenu({
  groups,
  ariaLabel = 'More actions',
  triggerTestId,
  className = '',
}: ActionMenuProps) {
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const menuId = useId()

  const visibleGroups = groups
    .map((g) => ({ ...g, items: g.items.filter(Boolean) }))
    .filter((g) => g.items.length > 0)

  useEffect(() => {
    if (!open) return

    const onPointerDown = (e: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        setOpen(false)
        triggerRef.current?.focus()
        return
      }
      if (!menuRef.current) return
      const focusables = Array.from(
        menuRef.current.querySelectorAll<HTMLElement>('[role="menuitem"]:not([disabled])'),
      )
      if (focusables.length === 0) return
      const idx = focusables.indexOf(document.activeElement as HTMLElement)
      if (e.key === 'ArrowDown') {
        e.preventDefault()
        focusables[(idx + 1 + focusables.length) % focusables.length]?.focus()
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        focusables[(idx - 1 + focusables.length) % focusables.length]?.focus()
      } else if (e.key === 'Home') {
        e.preventDefault()
        focusables[0]?.focus()
      } else if (e.key === 'End') {
        e.preventDefault()
        focusables[focusables.length - 1]?.focus()
      }
    }

    document.addEventListener('pointerdown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  if (visibleGroups.length === 0) return null

  return (
    <div ref={containerRef} className={`action-menu ${className}`.trim()}>
      <button
        ref={triggerRef}
        type="button"
        data-testid={triggerTestId}
        className={`btn action-menu-trigger ${open ? 'open' : ''}`}
        aria-label={ariaLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => setOpen((v) => !v)}
      >
        <MoreHorizontal size={16} />
      </button>

      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={ariaLabel}
          className="action-menu-popover"
        >
          {visibleGroups.map((group, gIdx) => (
            <div key={group.label || gIdx} className="action-menu-group" role="group" aria-label={group.label}>
              {group.label && <div className="action-menu-group-label">{group.label}</div>}
              {group.items.map((item) => {
                const itemClass = `action-menu-item ${item.danger ? 'danger' : ''}`
                if (item.href) {
                  return (
                    <a
                      key={item.id}
                      role="menuitem"
                      data-testid={item.testId}
                      className={itemClass}
                      href={item.href}
                      download={item.download}
                      onClick={() => setOpen(false)}
                    >
                      {item.icon && <span className="action-menu-icon" aria-hidden="true">{item.icon}</span>}
                      <span className="action-menu-label">{item.label}</span>
                      {item.badge != null && <span className="action-menu-badge">{item.badge}</span>}
                    </a>
                  )
                }
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="menuitem"
                    data-testid={item.testId}
                    className={itemClass}
                    disabled={item.disabled}
                    onClick={() => {
                      setOpen(false)
                      item.onClick?.()
                    }}
                  >
                    {item.icon && <span className="action-menu-icon" aria-hidden="true">{item.icon}</span>}
                    <span className="action-menu-label">{item.label}</span>
                    {item.badge != null && <span className="action-menu-badge">{item.badge}</span>}
                  </button>
                )
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
