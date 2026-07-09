import type { TrackedIP } from "../types";

const statusStyles: Record<string, string> = {
  Pending: "bg-slate-600/40 text-slate-200 ring-slate-500/40",
  Blocked: "bg-red-600/30 text-red-200 ring-red-500/40",
  "Not Blocked": "bg-amber-600/30 text-amber-200 ring-amber-500/40",
  Safe: "bg-emerald-600/30 text-emerald-200 ring-emerald-500/40",
};

export function StatusBadge({ status }: { status: string }) {
  const cls = statusStyles[status] ?? statusStyles.Pending;
  return (
    <span className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ${cls}`}>
      {status}
    </span>
  );
}

// ThreatBadge highlights malicious and repetitive-malicious IPs.
export function ThreatBadge({ ip }: { ip: TrackedIP }) {
  if (ip.repetitive) {
    return (
      <span className="inline-flex rounded-full bg-fuchsia-600/30 px-2.5 py-0.5 text-xs font-semibold text-fuchsia-200 ring-1 ring-fuchsia-500/40">
        Repetitive Malicious
      </span>
    );
  }
  if (ip.is_malicious) {
    return (
      <span className="inline-flex rounded-full bg-red-600/30 px-2.5 py-0.5 text-xs font-semibold text-red-200 ring-1 ring-red-500/40">
        Malicious
      </span>
    );
  }
  return (
    <span className="inline-flex rounded-full bg-slate-700/40 px-2.5 py-0.5 text-xs text-slate-300 ring-1 ring-slate-600/40">
      Clean
    </span>
  );
}
