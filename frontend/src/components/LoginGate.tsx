import { useState } from "react";
import { verifySecret } from "../api/client";

// LoginGate asks only for a shared secret (no username).
export function LoginGate({ onAuthed }: { onAuthed: () => void }) {
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secret) return;
    setBusy(true);
    setError(null);
    const ok = await verifySecret(secret);
    setBusy(false);
    if (ok) onAuthed();
    else setError("Incorrect secret.");
  };

  return (
    <div className="flex min-h-screen items-center justify-center px-6">
      <form
        onSubmit={submit}
        className="w-full max-w-sm rounded-xl border border-white/10 bg-panel/70 p-6 shadow-xl"
      >
        <h1 className="text-lg font-bold text-white">Wazuh IP Reputation Intel</h1>
        <p className="mt-1 text-sm text-slate-400">Enter the access secret to continue.</p>

        <input
          type="password"
          autoFocus
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          placeholder="Access secret"
          className="mt-4 w-full rounded-md border border-white/10 bg-ink px-3 py-2 text-sm text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/50"
        />

        {error && <p className="mt-2 text-sm text-red-300">{error}</p>}

        <button
          type="submit"
          disabled={busy || !secret}
          className="mt-4 w-full rounded-md bg-sky-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-sky-500 disabled:opacity-50"
        >
          {busy ? "Checking…" : "Unlock"}
        </button>
      </form>
    </div>
  );
}
