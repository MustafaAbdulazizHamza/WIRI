import type { SinceWindow, SortKey } from "../types";

interface Props {
  since: SinceWindow;
  sort: SortKey;
  order: "asc" | "desc";
  refreshing: boolean;
  onSince: (v: SinceWindow) => void;
  onSort: (v: SortKey) => void;
  onOrder: (v: "asc" | "desc") => void;
  onScan: () => void;
  onExport: () => void;
}

const windows: { v: SinceWindow; label: string }[] = [
  { v: "24h", label: "Last 24h" },
  { v: "7d", label: "Last 7 days" },
  { v: "all", label: "All time" },
];

const sorts: { v: SortKey; label: string }[] = [
  { v: "score", label: "Abuse score" },
  { v: "occurrence", label: "Occurrences" },
  { v: "last_seen", label: "Last seen" },
];

const selectCls =
  "rounded-md border border-white/10 bg-panel px-3 py-1.5 text-sm text-slate-200 focus:outline-none focus:ring-2 focus:ring-sky-500/50";

export function FilterBar({
  since,
  sort,
  order,
  refreshing,
  onSince,
  onSort,
  onOrder,
  onScan,
  onExport,
}: Props) {
  return (
    <div className="flex flex-wrap items-center gap-3">
      <select className={selectCls} value={since} onChange={(e) => onSince(e.target.value as SinceWindow)}>
        {windows.map((w) => (
          <option key={w.v} value={w.v}>
            {w.label}
          </option>
        ))}
      </select>

      <select className={selectCls} value={sort} onChange={(e) => onSort(e.target.value as SortKey)}>
        {sorts.map((s) => (
          <option key={s.v} value={s.v}>
            Sort: {s.label}
          </option>
        ))}
      </select>

      <button
        className={selectCls + " hover:bg-white/5"}
        onClick={() => onOrder(order === "desc" ? "asc" : "desc")}
        title="Toggle order"
      >
        {order === "desc" ? "↓ Desc" : "↑ Asc"}
      </button>

      <button
        onClick={onExport}
        className="ml-auto rounded-md border border-white/10 bg-panel px-4 py-1.5 text-sm font-medium text-slate-200 transition hover:bg-white/5"
        title="Download current view as CSV"
      >
        Export CSV
      </button>

      <button
        onClick={onScan}
        disabled={refreshing}
        className="rounded-md bg-sky-600 px-4 py-1.5 text-sm font-medium text-white transition hover:bg-sky-500 disabled:opacity-50"
      >
        {refreshing ? "Scanning…" : "Run scan now"}
      </button>
    </div>
  );
}
