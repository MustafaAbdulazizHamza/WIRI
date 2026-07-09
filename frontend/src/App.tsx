import { useCallback, useEffect, useState } from "react";
import { AuthError, clearToken, exportCSV, fetchIPs, runScan, setStatus } from "./api/client";
import { FilterBar } from "./components/FilterBar";
import { IpTable } from "./components/IpTable";
import { LoginGate } from "./components/LoginGate";
import type { ConfigAudit, SinceWindow, SortKey, TrackedIP, UserStatus } from "./types";

export default function App() {
  const [authed, setAuthed] = useState(false);
  const [ips, setIps] = useState<TrackedIP[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [busyIP, setBusyIP] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastScan, setLastScan] = useState<ConfigAudit | null>(null);

  const [since, setSince] = useState<SinceWindow>("24h");
  const [sort, setSort] = useState<SortKey>("score");
  const [order, setOrder] = useState<"asc" | "desc">("desc");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchIPs(since, sort, order);
      setIps(res.ips);
      setAuthed(true);
    } catch (e) {
      if (e instanceof AuthError) {
        setAuthed(false);
        return;
      }
      setAuthed(true); // reached backend, just an operational error
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [since, sort, order]);

  useEffect(() => {
    load();
  }, [load]);

  // Poll every 30s so the dashboard reflects background scans.
  useEffect(() => {
    const id = setInterval(load, 30_000);
    return () => clearInterval(id);
  }, [load]);

  const onScan = async () => {
    setScanning(true);
    setError(null);
    try {
      const res = await runScan();
      setLastScan(res.last_scan);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setScanning(false);
    }
  };

  const onSet = async (ip: string, status: UserStatus) => {
    setBusyIP(ip);
    // Optimistic update.
    setIps((prev) => prev.map((r) => (r.ip === ip ? { ...r, user_status: status } : r)));
    try {
      await setStatus(ip, status);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      await load(); // revert to server truth on failure
    } finally {
      setBusyIP(null);
    }
  };

  const onExport = async () => {
    setError(null);
    try {
      await exportCSV(since, sort, order);
    } catch (e) {
      if (e instanceof AuthError) {
        setAuthed(false);
        return;
      }
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const onLogout = () => {
    clearToken();
    setAuthed(false);
    setIps([]);
  };

  const maliciousCount = ips.filter((i) => i.is_malicious).length;

  if (!authed) {
    return <LoginGate onAuthed={load} />;
  }

  return (
    <div className="mx-auto max-w-7xl px-6 py-8">
      <header className="mb-6 flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Wazuh IP Reputation Intel
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            {ips.length} tracked · {maliciousCount} malicious
            {lastScan?.run_finished && (
              <>
                {" "}
                · last scan {new Date(lastScan.run_finished).toLocaleTimeString()} (
                {lastScan.api_calls} API / {lastScan.cache_hits} cached)
              </>
            )}
          </p>
        </div>
        <button
          onClick={onLogout}
          className="rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-300 transition hover:bg-white/5"
        >
          Lock
        </button>
      </header>

      <div className="mb-4">
        <FilterBar
          since={since}
          sort={sort}
          order={order}
          refreshing={scanning}
          onSince={setSince}
          onSort={setSort}
          onOrder={setOrder}
          onScan={onScan}
          onExport={onExport}
        />
      </div>

      {error && (
        <div className="mb-4 break-words rounded-md border border-red-500/30 bg-red-600/10 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      <IpTable ips={ips} loading={loading} busyIP={busyIP} onSet={onSet} />
    </div>
  );
}
