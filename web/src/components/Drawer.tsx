import React, { useCallback, useEffect, useRef, useState } from 'react'
import { AlertTriangle, X } from 'lucide-react'
import { resolveDismissAction } from '../utils/dirty'

// Tracks nested open drawers so Escape only triggers on the topmost drawer.
const openDrawerStack: symbol[] = []

export interface UseUnsavedGuardOptions {
  dirty: boolean
  saving?: boolean
  onClose: () => void
}

export interface UnsavedGuardState {
  confirmOpen: boolean
  requestClose: () => void
  cancelDiscard: () => void
  confirmDiscard: () => void
}

/**
 * Reusable dismiss guard hook for any drawer, dialog, or modal form.
 * When `dirty` is true and `saving` is false, `requestClose` opens a
 * confirmation state instead of immediately discarding user input.
 */
export function useUnsavedGuard({ dirty, saving = false, onClose }: UseUnsavedGuardOptions): UnsavedGuardState {
  const [confirmOpen, setConfirmOpen] = useState(false)

  useEffect(() => {
    if (!dirty) {
      setConfirmOpen(false)
    }
  }, [dirty])

  const requestClose = useCallback(() => {
    const decision = resolveDismissAction(dirty, saving)
    if (decision === 'block') return
    if (decision === 'confirm') {
      setConfirmOpen(true)
      return
    }
    onClose()
  }, [dirty, saving, onClose])

  const cancelDiscard = useCallback(() => {
    setConfirmOpen(false)
  }, [])

  const confirmDiscard = useCallback(() => {
    setConfirmOpen(false)
    onClose()
  }, [onClose])

  return { confirmOpen, requestClose, cancelDiscard, confirmDiscard }
}

export interface DiscardConfirmDialogProps {
  open: boolean
  title?: string
  message?: string
  confirmLabel?: string
  cancelLabel?: string
  onCancel: () => void
  onConfirm: () => void
}

/**
 * Styled in-app confirmation modal layered above slide-over drawers.
 */
export function DiscardConfirmDialog({
  open,
  title = 'Discard unsaved changes?',
  message = 'You have unsaved changes. If you close this panel now, your input will be lost.',
  confirmLabel = 'Discard changes',
  cancelLabel = 'Keep editing',
  onCancel,
  onConfirm,
}: DiscardConfirmDialogProps) {
  if (!open) return null

  return (
    <div
      className="dialog-overlay confirm-overlay"
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="unsaved-confirm-title"
      data-testid="unsaved-confirm-dialog"
      onClick={(e) => {
        if (e.target === e.currentTarget) onCancel()
      }}
    >
      <div className="dialog" style={{ maxWidth: 410 }} onClick={(e) => e.stopPropagation()}>
        <div className="drawer-head">
          <div className="row" style={{ gap: 8 }}>
            <AlertTriangle size={16} style={{ color: 'var(--status-warn)', flexShrink: 0 }} />
            <div id="unsaved-confirm-title" className="drawer-title">{title}</div>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-icon-sm"
            aria-label="Keep editing"
            onClick={onCancel}
          >
            <X size={15} />
          </button>
        </div>
        <div className="card-body">
          <p className="hint" style={{ fontSize: 13.5, lineHeight: 1.5, color: 'var(--text-secondary)' }}>
            {message}
          </p>
        </div>
        <div className="drawer-foot">
          <button
            type="button"
            data-testid="unsaved-keep-editing-btn"
            className="btn"
            autoFocus
            onClick={onCancel}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            data-testid="unsaved-discard-btn"
            className="btn btn-danger"
            onClick={onConfirm}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

export interface DrawerProps {
  title: React.ReactNode
  leading?: React.ReactNode
  dirty?: boolean
  saving?: boolean
  confirmTitle?: string
  confirmMessage?: string
  backdropTestId?: string
  onClose: () => void
  children: React.ReactNode | ((helpers: { requestClose: () => void }) => React.ReactNode)
}

/**
 * Modular slide-over drawer with drag-safe backdrop dismissal, stack-aware
 * Escape handling, and opt-in unsaved-changes confirmation.
 */
export function Drawer({
  title,
  leading,
  dirty = false,
  saving = false,
  confirmTitle,
  confirmMessage,
  backdropTestId = 'drawer-backdrop',
  onClose,
  children,
}: DrawerProps) {
  const { confirmOpen, requestClose, cancelDiscard, confirmDiscard } = useUnsavedGuard({
    dirty,
    saving,
    onClose,
  })
  const drawerIdRef = useRef<symbol>(Symbol('drawer'))
  const mouseDownOnBackdropRef = useRef(false)

  useEffect(() => {
    const id = drawerIdRef.current
    openDrawerStack.push(id)
    return () => {
      const idx = openDrawerStack.lastIndexOf(id)
      if (idx >= 0) openDrawerStack.splice(idx, 1)
    }
  }, [])

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      if (openDrawerStack[openDrawerStack.length - 1] !== drawerIdRef.current) return
      e.preventDefault()
      if (confirmOpen) {
        cancelDiscard()
      } else {
        requestClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [confirmOpen, cancelDiscard, requestClose])

  return (
    <>
      <div
        className="overlay"
        data-testid={backdropTestId}
        onMouseDown={(e) => {
          mouseDownOnBackdropRef.current = e.target === e.currentTarget
        }}
        onClick={(e) => {
          if (e.target === e.currentTarget && mouseDownOnBackdropRef.current) {
            requestClose()
          }
          mouseDownOnBackdropRef.current = false
        }}
      >
        <div className="drawer" onClick={(e) => e.stopPropagation()}>
          <div className="drawer-head">
            <div className="row" style={{ gap: 8, minWidth: 0 }}>
              {leading}
              <div className="drawer-title">{title}</div>
            </div>
            <button
              type="button"
              data-testid="drawer-close-btn"
              className="btn btn-ghost btn-icon-sm"
              aria-label="Close"
              disabled={saving}
              onClick={requestClose}
            >
              <X size={16} />
            </button>
          </div>
          {typeof children === 'function' ? children({ requestClose }) : children}
        </div>
      </div>

      <DiscardConfirmDialog
        open={confirmOpen}
        title={confirmTitle}
        message={confirmMessage}
        onCancel={cancelDiscard}
        onConfirm={confirmDiscard}
      />
    </>
  )
}
