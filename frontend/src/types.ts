export type UserStatus = "Pending" | "Blocked" | "Not Blocked" | "Safe";

export interface TrackedIP {
  ip: string;
  abuse_score: number;
  is_malicious: boolean;
  user_status: UserStatus;
  first_seen: string;
  last_seen: string;
  occurrence_count: number;
  repetitive: boolean;
}

export interface ConfigAudit {
  id: number;
  run_started: string;
  run_finished?: string;
  ips_seen: number;
  api_calls: number;
  cache_hits: number;
  status: string;
}

export type SinceWindow = "24h" | "7d" | "all";
export type SortKey = "score" | "occurrence" | "last_seen";
