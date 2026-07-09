import type { TrackedIP, UserStatus } from "../types";
import { IpRow } from "./IpRow";

interface Props {
  ips: TrackedIP[];
  loading: boolean;
  busyIP: string | null;
  onSet: (ip: string, status: UserStatus) => void;
}

const headers = [
  "IP",
  "Abuse score",
  "Reputation",
  "Occurrences",
  "First seen",
  "Last seen",
  "Status",
  "Actions",
];

export function IpTable({ ips, loading, busyIP, onSet }: Props) {
  return (
    <div className="overflow-x-auto rounded-xl border border-white/10 bg-panel/60">
      <table className="min-w-full divide-y divide-white/10">
        <thead>
          <tr className="text-left text-xs font-semibold uppercase tracking-wide text-slate-400">
            {headers.map((h) => (
              <th key={h} className="px-4 py-3">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading && ips.length === 0 ? (
            <tr>
              <td colSpan={headers.length} className="px-4 py-10 text-center text-slate-400">
                Loading…
              </td>
            </tr>
          ) : ips.length === 0 ? (
            <tr>
              <td colSpan={headers.length} className="px-4 py-10 text-center text-slate-400">
                No tracked IPs in this window. Run a scan to populate.
              </td>
            </tr>
          ) : (
            ips.map((ip) => (
              <IpRow key={ip.ip} ip={ip} busy={busyIP === ip.ip} onSet={onSet} />
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
