"use client";
import { pqcView, type PqcReadiness } from "@leapscore/contracts";
import { ChevronDownIcon } from "lucide-react";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";

/**
 * Sealed PQC readiness block (spec: report-rendering, pqc-readiness).
 * Wording comes from the shared `pqcView`, so the site and the CLI reports
 * cannot drift. A report without `pqc` renders nothing; an unscored verdict
 * renders its statement instead of a number. The block never feeds the headline.
 */
export function PqcSection({ pqc, defaultOpen = false }: { pqc?: PqcReadiness; defaultOpen?: boolean }) {
  if (!pqc) return null;
  const v = pqcView(pqc);
  return (
    <section aria-label={v.heading} className="instrument-panel rounded-lg p-4" data-testid="pqc-section">
      <h3 className="text-sm font-medium text-ink">{v.heading}</h3>
      <p className="mt-1 font-mono text-sm text-ink" data-testid="pqc-headline">
        {v.headline}
      </p>
      <p className="mt-0.5 text-xs text-faint">
        {v.profile}
        {v.grades ? ` · ${v.grades}` : ""} · {v.confidence}
      </p>
      {v.cap && <p className="mt-2 text-xs text-muted" data-testid="pqc-cap">{v.cap}</p>}
      {v.statement && <p className="mt-2 text-xs text-muted">{v.statement}</p>}
      {v.scope && <p className="mt-2 text-xs text-muted">{v.scope}</p>}
      {v.inventory.length > 0 && (
        <Collapsible className="mt-3" defaultOpen={defaultOpen}>
          <CollapsibleTrigger className="group flex w-full cursor-pointer items-center justify-between gap-3 text-left text-xs font-medium text-ink focus-visible:outline focus-visible:outline-1 focus-visible:outline-foreground/30">
            <span>Cryptographic inventory ({v.inventory.length})</span>
            <ChevronDownIcon aria-hidden className="size-4 shrink-0 text-faint transition-transform group-data-[panel-open]:rotate-180" />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <table className="mt-2 w-full text-left text-xs">
              <thead className="text-faint">
                <tr>
                  <th className="py-1 pr-2 font-normal">Algorithm</th>
                  <th className="py-1 pr-2 font-normal">Status</th>
                  <th className="py-1 pr-2 font-normal">Key exchange</th>
                  <th className="py-1 pr-2 font-normal">Signature</th>
                  <th className="py-1 font-normal">Reference</th>
                </tr>
              </thead>
              <tbody>
                {v.inventory.map((i) => (
                  <tr key={`${i.algorithm}-${i.detail}`} className="border-t border-border/40 align-top">
                    <td className="py-1 pr-2 font-mono">
                      {i.algorithm}
                      {i.detail && <span className="block text-faint">{i.detail}</span>}
                    </td>
                    <td className="py-1 pr-2">{i.status}</td>
                    <td className="py-1 pr-2">{i.kex}</td>
                    <td className="py-1 pr-2">{i.sig}</td>
                    <td className="py-1 text-faint">{i.reference}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CollapsibleContent>
        </Collapsible>
      )}
      {v.effort.length > 0 && (
        <Collapsible className="mt-3" defaultOpen={defaultOpen}>
          <CollapsibleTrigger className="group flex w-full cursor-pointer items-center justify-between gap-3 text-left text-xs font-medium text-ink focus-visible:outline focus-visible:outline-1 focus-visible:outline-foreground/30">
            <span>Migration effort</span>
            <ChevronDownIcon aria-hidden className="size-4 shrink-0 text-faint transition-transform group-data-[panel-open]:rotate-180" />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-muted">
              {v.effort.map((e) => (
                <li key={e}>{e}</li>
              ))}
            </ul>
          </CollapsibleContent>
        </Collapsible>
      )}
      {(v.notExamined || v.uncovered) && (
        <p className="mt-3 text-xs text-faint">{[v.notExamined, v.uncovered].filter(Boolean).join(" ")}</p>
      )}
    </section>
  );
}
