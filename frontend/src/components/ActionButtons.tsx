import type { UserStatus } from "../types";

interface Props {
  current: UserStatus;
  busy: boolean;
  onSet: (status: UserStatus) => void;
}

const actions: { label: string; status: UserStatus; active: string; idle: string }[] = [
  {
    label: "Block",
    status: "Blocked",
    active: "bg-red-600 text-white",
    idle: "bg-red-600/15 text-red-300 hover:bg-red-600/30",
  },
  {
    label: "Not Blocked",
    status: "Not Blocked",
    active: "bg-amber-500 text-white",
    idle: "bg-amber-500/15 text-amber-300 hover:bg-amber-500/30",
  },
  {
    label: "Safe",
    status: "Safe",
    active: "bg-emerald-600 text-white",
    idle: "bg-emerald-600/15 text-emerald-300 hover:bg-emerald-600/30",
  },
];

export function ActionButtons({ current, busy, onSet }: Props) {
  return (
    <div className="flex gap-1.5">
      {actions.map((a) => {
        const isActive = current === a.status;
        return (
          <button
            key={a.status}
            disabled={busy || isActive}
            onClick={() => onSet(a.status)}
            className={`rounded-md px-2.5 py-1 text-xs font-medium transition disabled:cursor-default ${
              isActive ? a.active : a.idle
            } ${busy ? "opacity-50" : ""}`}
            title={`Mark as ${a.status}`}
          >
            {a.label}
          </button>
        );
      })}
    </div>
  );
}
