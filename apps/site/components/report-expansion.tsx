"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

import {
  EMPTY_EXPANSION,
  expandRow as expandRowIn,
  parseRowHash,
  setCategoryOpen,
  setRowOpen,
  type ExpansionState,
  type RowIndex,
} from "@/lib/report-expansion";

interface ReportExpansion {
  isCategoryOpen: (id: string) => boolean;
  setCategoryOpen: (id: string, open: boolean) => void;
  isRowOpen: (id: string) => boolean;
  setRowOpen: (id: string, open: boolean) => void;
  /** Open a row's category and the row, then scroll it into view. */
  expandRow: (id: string) => void;
}

const Ctx = createContext<ReportExpansion | null>(null);

/** The report's shared open state, or null when rendered outside a report view. */
export function useReportExpansion(): ReportExpansion | null {
  return useContext(Ctx);
}

/**
 * Owns category/row open state so a `#row-<ID>` anchor can open collapsed
 * targets. Reads the hash on mount and on `hashchange`; lever and band-path
 * links also call `expandRow` directly because re-clicking the current hash
 * fires no `hashchange`.
 */
export function ReportExpansionProvider({
  rowIndex,
  children,
}: {
  rowIndex: RowIndex;
  children: ReactNode;
}) {
  const [state, setState] = useState<ExpansionState>(EMPTY_EXPANSION);
  // Bumped per navigation so repeated requests for one row still re-scroll.
  const [scroll, setScroll] = useState<{ id: string; n: number } | null>(null);

  const expandRow = useCallback(
    (id: string) => {
      if (!rowIndex.has(id)) return;
      setState((s) => expandRowIn(s, rowIndex, id));
      setScroll((s) => ({ id, n: (s?.n ?? 0) + 1 }));
    },
    [rowIndex],
  );

  useEffect(() => {
    const apply = () => {
      const id = parseRowHash(window.location.hash);
      if (id) expandRow(id);
    };
    apply();
    window.addEventListener("hashchange", apply);
    return () => window.removeEventListener("hashchange", apply);
  }, [expandRow]);

  // Scroll after the open state has committed and the row has mounted.
  useEffect(() => {
    if (!scroll) return;
    const frame = requestAnimationFrame(() => {
      document.getElementById(`row-${scroll.id}`)?.scrollIntoView({ block: "start" });
    });
    return () => cancelAnimationFrame(frame);
  }, [scroll]);

  const value = useMemo<ReportExpansion>(
    () => ({
      isCategoryOpen: (id) => state.categories.includes(id),
      setCategoryOpen: (id, open) => setState((s) => setCategoryOpen(s, id, open)),
      isRowOpen: (id) => state.rows.includes(id),
      setRowOpen: (id, open) => setState((s) => setRowOpen(s, id, open)),
      expandRow,
    }),
    [state, expandRow],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
