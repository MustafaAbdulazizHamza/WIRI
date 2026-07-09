// VTButton opens the VirusTotal IP report for the given IP in a new tab.
export function VTButton({ ip }: { ip: string }) {
  const url = `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}`;
  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      title={`Look up ${ip} on VirusTotal`}
      className="inline-flex items-center gap-1 rounded-md bg-indigo-600/15 px-2.5 py-1 text-xs font-medium text-indigo-300 ring-1 ring-indigo-500/30 transition hover:bg-indigo-600/30"
    >
      <svg viewBox="0 0 24 24" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="2">
        <path d="M14 3h7v7" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M21 3l-9 9" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M21 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      VT
    </a>
  );
}
