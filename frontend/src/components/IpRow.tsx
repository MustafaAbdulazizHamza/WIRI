import type { TrackedIP, UserStatus } from "../types";
import { ActionButtons } from "./ActionButtons";
import { StatusBadge, ThreatBadge } from "./StatusBadge";
import { VTButton } from "./VTButton";

interface Props {
  ip: TrackedIP;
  busy: boolean;
  onSet: (ip: string, status: UserStatus) => void;
}

function fmt(ts: string): string {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleString();
}

function scoreColor(score: number): string {
  if (score >= 75) return "text-red-400";
  if (score >= 25) return "text-amber-400";
  return "text-slate-300";
}

export function IpRow({ ip, busy, onSet }: Props) {
  return (
    <tr className="border-b border-white/5 hover:bg-white/[0.03]">
      <td className="px-4 py-3 font-mono text-sm text-slate-100">{ip.ip}</td>
      <td className={`px-4 py-3 text-sm font-semibold ${scoreColor(ip.abuse_score)}`}>
        {ip.abuse_score}
      </td>
      <td className="px-4 py-3">
        <ThreatBadge ip={ip} />
      </td>
      <td className="px-4 py-3 text-center text-sm text-slate-200">{ip.occurrence_count}</td>
      <td className="px-4 py-3 text-sm text-slate-400">{fmt(ip.first_seen)}</td>
      <td className="px-4 py-3 text-sm text-slate-400">{fmt(ip.last_seen)}</td>
      <td className="px-4 py-3">
        <StatusBadge status={ip.user_status} />
      </td>
      <td className="px-4 py-3">
        <div className="flex items-center gap-2">
          <ActionButtons current={ip.user_status} busy={busy} onSet={(s) => onSet(ip.ip, s)} />
          <VTButton ip={ip.ip} />
        </div>
      </td>
    </tr>
  );
}
