/**
 * Pure open-state logic for the report view's collapsible sections
 * (spec: report-rendering — "Row anchors expand collapsed targets").
 *
 * Kept free of React and the DOM so the hash and expand rules are testable
 * without a browser; `components/report-expansion.tsx` wires it to state.
 */

export interface ExpansionState {
  /** Category ids whose row list is open. Any number may be open at once. */
  categories: readonly string[];
  /** Row ids whose detail is open. */
  rows: readonly string[];
}

export const EMPTY_EXPANSION: ExpansionState = { categories: [], rows: [] };

/** Maps every rendered row id to the category that owns it. */
export type RowIndex = ReadonlyMap<string, string>;

const ROW_HASH = /^#row-(.+)$/;

/** The row id a `#row-<ID>` fragment names, or null for any other fragment. */
export function parseRowHash(hash: string): string | null {
  const m = ROW_HASH.exec(hash);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

function toggled(list: readonly string[], id: string, open: boolean): readonly string[] {
  const has = list.includes(id);
  if (open) return has ? list : [...list, id];
  return has ? list.filter((x) => x !== id) : list;
}

export function setCategoryOpen(state: ExpansionState, id: string, open: boolean): ExpansionState {
  const categories = toggled(state.categories, id, open);
  return categories === state.categories ? state : { ...state, categories };
}

export function setRowOpen(state: ExpansionState, id: string, open: boolean): ExpansionState {
  const rows = toggled(state.rows, id, open);
  return rows === state.rows ? state : { ...state, rows };
}

/**
 * Open a row and its owning category. A row that is not in the index (not
 * rendered) changes nothing, so an unknown fragment is silently ignored.
 */
export function expandRow(state: ExpansionState, index: RowIndex, rowId: string): ExpansionState {
  const category = index.get(rowId);
  if (category === undefined) return state;
  return setRowOpen(setCategoryOpen(state, category, true), rowId, true);
}
