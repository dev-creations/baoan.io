export type DismissDecision = 'block' | 'confirm' | 'close'

/**
 * Recursively sorts plain-object keys so logically identical form states
 * always serialize to the exact same snapshot string.
 */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalize)
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = canonicalize((value as Record<string, unknown>)[key])
    }
    return out
  }
  return value
}

/**
 * Produces a deterministic snapshot string for any JSON-serializable form state.
 *
 * @case key_order_independent: ({"b":2,"a":1}) => "{\"a\":1,\"b\":2}"
 * @case primitive_string: ("hello") => "\"hello\""
 */
export function snapshotFormState(state: unknown): string {
  return JSON.stringify(canonicalize(state))
}

/**
 * Compares the current form state against a captured initial snapshot string.
 *
 * @case unchanged_object: ("{\"a\":1,\"b\":\"x\"}", {"b":"x","a":1}) => false
 * @case changed_value: ("{\"a\":1,\"b\":\"x\"}", {"a":1,"b":"y"}) => true
 * @case changed_nested: ("{\"cfg\":{\"token\":\"\"}}", {"cfg":{"token":"glpat-123"}}) => true
 */
export function hasUnsavedChanges(initialSnapshot: string, currentState: unknown): boolean {
  return snapshotFormState(currentState) !== initialSnapshot
}

/**
 * Decides how a drawer dismiss attempt (backdrop click, Escape, Close, or Cancel)
 * should behave given dirty and saving flags.
 *
 * @case saving_blocks_dirty_dismiss: (true, true) => "block"
 * @case saving_blocks_clean_dismiss: (false, true) => "block"
 * @case dirty_requires_confirm: (true, false) => "confirm"
 * @case clean_closes_immediately: (false, false) => "close"
 */
export function resolveDismissAction(dirty: boolean, saving: boolean): DismissDecision {
  if (saving) return 'block'
  if (dirty) return 'confirm'
  return 'close'
}
