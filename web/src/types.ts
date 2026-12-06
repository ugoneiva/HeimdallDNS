// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

// Tipos espelhando as respostas da API do HeimdallDNS.

export type Counts = {
  total: number
  forwarded: number
  cached: number
  blocked: number
  isolated: number
  local: number
  refused: number
  errors: number
}

export type UpstreamStat = {
  address: string
  latency_ms: number
  ok: number
  fail: number
  healthy: boolean
}

export type Status = {
  version: string
  uptime_s: number
  queries: Counts & { total: number }
  cache: { entries: number; hits: number; misses: number }
  upstreams: UpstreamStat[]
  rules: { block: number; allow: number }
  clients: number
  history: { dropped_events: number; dropped_rows: number } | null
  update?: UpdateInfo
}

export type Settings = {
  name?: string
  isolated?: boolean
  isolate_mode?: string
  isolate_reason?: string
  isolated_at?: string
  exceptions?: string[]
  allow?: string[]
  deny?: string[]
  skip_global_lists?: boolean
  access_token?: string
  group?: string
  kind?: string
}

export type GroupSchedule = {
  name: string
  days?: number[]
  start: string
  end: string
  block_all?: boolean
  allow?: string[]
  deny?: string[]
  categories?: string[]
  disabled?: boolean
}
export type DeviceGroup = {
  id: string
  name: string
  description?: string
  allow?: string[]
  deny?: string[]
  skip_global_lists?: boolean
  schedules?: GroupSchedule[]
  categories?: string[]
  safesearch?: boolean
  members: string[]
  active: string[]
}

export type Device = {
  id: string
  display: string
  mac?: string
  vendor?: string
  hostname?: string
  ips: string[]
  first_seen: string
  last_seen: string
  queries: number
  blocked: number
  settings: Settings
}

export type QueryEntry = {
  id?: number
  time: string
  client_ip: string
  client_id?: string
  client_name?: string
  name: string
  type: string
  status: string
  rcode: string
  rule?: string
  category?: string
  upstream?: string
  duration_ms: number
}

export type Summary = {
  from: string
  to: string
  counts: Counts
  blocked_pct: number
  cached_pct: number
  avg_forward_ms: number
  active_clients: number
}

export type Bucket = Counts & { time: string; avg_forward_ms: number }

export type Timeseries = { step_s: number; points: Bucket[] }

export type Ranked = { key: string; name?: string; count: number; blocked?: number }

export type Second = { t: number; total: number; blocked: number; cached: number }

export type ListStatus = {
  id?: number
  name: string
  url: string
  enabled: boolean
  fixed: boolean
  category: '' | 'threat'
  rules: number
  invalid: number
  updated_at?: string
  error?: string
  /** Quando o autor atualizou a fonte pela última vez (data declarada, do servidor ou da última mudança). */
  source_date?: string
  /** Parada há mais de 14 dias, mesmo baixando sem erro. */
  stale?: boolean
}

export type Rules = {
  config_allow: string[]
  config_deny: string[]
  allow: string[]
  deny: string[]
}

export type Service = { id: string; name: string; group: string; domains: string[] }

export type Role = 'admin' | 'operator' | 'viewer'
export type UserInfo = {
  id: number
  username: string
  display: string
  role: Role
  source: 'local' | 'ad'
  mfa: boolean
  mfa_required: boolean
  passkeys: number
  recovery_left: number
  disabled: boolean
  created: string
  last_login: string
}
export type SessionInfo = {
  id: string
  user_id: number
  username?: string
  created: string
  expires: string
  last_seen: string
  ip: string
  user_agent: string
  method: string
  current: boolean
}
export type PasskeyInfo = { id: string; name: string; created: string; last_used?: string }
export type AuthState = {
  setup_required: boolean
  authenticated: boolean
  version: string
  mode?: 'dns' | 'console'
  role?: Role
  user?: UserInfo
  wizard?: boolean
  ad_login?: boolean
}
export type APIToken = {
  id: number
  name: string
  prefix: string
  role: Role
  created: string
  expires: string
  last_used: string
  created_by: string
}

export type DomainTest = {
  name: string
  verdict: 'allowed' | 'blocked' | 'isolated'
  rule: string
  source: '' | 'global' | 'client' | 'nrd'
  category?: string
  registered_days_ago?: number
  global: { verdict: string; rule: string }
  client?: { id: string; name: string; isolated: boolean; verdict: string; rule: string; skip_global_lists: boolean }
}

export type SecurityEvent = {
  id: number
  first_seen: string
  last_seen: string
  count: number
  kind: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  client_id?: string
  client_ip?: string
  client_name?: string
  domain?: string
  summary: string
  details?: Record<string, unknown>
  status: 'open' | 'ack'
}

export type SecuritySummary = {
  open: Partial<Record<SecurityEvent['severity'], number>>
  open_total: number
  last_24h: Record<string, number>
}

export type SecuritySettings = {
  dga: boolean
  tunnel: boolean
  nrd: boolean
  nrd_action: 'alert' | 'block'
  nrd_max_days: number
  new_device: boolean
  auto_isolate: string[]
  ignore_domains: string[]
}

export type DeviceAccess = {
  public_host: string
  doh: boolean
  dot: boolean
  token?: string
  doh_url?: string
  dot_host?: string
}

export type DHCPLease = {
  ip: string
  mac: string
  hostname?: string
  expires: string
  active: boolean
  reserved: boolean
  client_id?: string
  client_name?: string
}

export type DHCPReservation = { mac: string; ip: string; name?: string }

export type DHCPState = {
  enabled: boolean
  config?: {
    interface: string
    range_start: string
    range_end: string
    subnet: string
    server_ip: string
    routers: string[] | null
    dns: string[]
    domain: string
    lease_time: string
  }
  leases?: DHCPLease[]
  reservations?: DHCPReservation[]
}

export type HAStatus = {
  role: '' | 'primary' | 'replica'
  version?: string
  replicas?: { addr: string; last_seen: string; version: string }[]
  replica?: { primary_url: string; version: string; last_sync?: string; error?: string }
}

export type TenantState = {
  id: string
  name: string
  url: string
  insecure_tls: boolean
  online: boolean
  error?: string
  last_ok?: string
  checked?: string
  version?: string
  uptime_s: number
  clients: number
  rules: number
  queries_24h: number
  blocked_pct: number
  active_devices: number
  open_alerts: Partial<Record<'critical' | 'high' | 'medium' | 'low', number>>
  open_total: number
  upstreams_ok: number
  upstreams: number
  ha_role: string
}

export type ConsoleAlert = {
  tenant_id: string
  tenant_name: string
  id: number
  kind: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  summary: string
  client_name?: string
  client_ip?: string
  domain?: string
  count: number
  last_seen: string
}

export type ADInfo = {
  info: { base_dn: string; forest_dn: string; dns_host_name: string; domain: string; vendor: string; functional_level: number; write: boolean }
  mfa: boolean
  can_write: boolean
  policy: { user_ous: string[]; managed_groups: string[]; dns_zones: string[] }
}

export type ADUser = {
  dn: string
  sam: string
  upn?: string
  display_name?: string
  given_name?: string
  surname?: string
  mail?: string
  title?: string
  department?: string
  description?: string
  enabled: boolean
  locked: boolean
  privileged: boolean
  manageable: boolean
  last_logon?: string
  pwd_last_set?: string
  created?: string
  groups: string[]
}

export type ADGroup = { dn: string; name: string; description?: string; members: number; privileged: boolean; managed: boolean }

export type ADZone = { name: string; dn: string; location: string; editable: boolean }

export type ADRecord = { name: string; type: string; ttl: number; data: string; static: boolean; protected: boolean }

export type ADComputer = {
  dn: string
  name: string
  dns_host_name?: string
  os?: string
  os_version?: string
  description?: string
  enabled: boolean
  last_logon?: string
  ou: string
}

export type AuditEntry = {
  id: number
  time: string
  actor: string
  ip?: string
  action: string
  target?: string
  details?: Record<string, unknown>
  ok: boolean
  error?: string
}

export type LocalRecord = { name: string; type: 'A' | 'AAAA' | 'CNAME'; value: string }
export type LocalRecords = { config: LocalRecord[]; records: LocalRecord[] }
export type ForwardRule = { domain?: string; network?: string; servers: string[]; comment?: string }
export type ForwardState = { rules: ForwardRule[]; config: ForwardRule[]; private_reverse: 'local' | 'upstream' }
export type UpstreamState = {
  servers: string[]
  mode: string
  custom: boolean
  config_servers: string[]
  config_mode: string
  stats: {
    address: string
    latency_ms: number
    ok: number
    fail: number
    healthy: boolean
    dnssec: 'yes' | 'no' | 'unknown'
    in_use: boolean
    quarantined?: boolean
    quarantine_until?: string
    fail_streak?: number
    last_error?: string
  }[]
}

export type Protection = {
  cname_check: boolean
  rebind: boolean
  rebind_allow: string[]
  firefox_canary: boolean
  block_icloud_relay: boolean
}

export type ProtectionState = {
  settings: Protection
  config: Protection
  custom: boolean
  rebind_active: boolean
}

export type UpdateJob = {
  state: 'idle' | 'running' | 'success' | 'uptodate' | 'failed'
  from?: string
  to?: string
  format?: string
  requested_by?: string
  started?: string
  finished?: string
  error?: string
}

export type UpdateState = {
  supported: boolean
  reason: string
  info: UpdateInfo
  job: UpdateJob
  pending_since: string | null
  log: string
  offset: number
  reset: boolean
}

export type UpdateInfo = {
  enabled: boolean
  current: string
  latest?: string
  available: boolean
  url?: string
  published?: string
  checked_at?: string
  error?: string
}

export type BackupManifest = {
  app: string
  version: string
  schema: number
  created: string
  hostname: string
  full: boolean
  has_config: boolean
  encrypted: boolean
}
export type BackupFile = { name: string; size: number; created: string }
export type BackupList = { files: BackupFile[]; dir: string; auto: boolean }
export type RestoreState = { pending: BackupManifest | null; can_restart: boolean }

export type PiholeExport = {
  version: string
  lists: { url: string; name: string; enabled: boolean; allow: boolean }[]
  deny: string[]
  allow: string[]
  hosts: LocalRecord[]
  reservations: { mac: string; ip: string; name?: string }[]
  upstreams: string[]
  clients: { ref: string; name: string }[]
  groups: number
  skipped: string[]
}
export type PiholePreview = { id: string; export: PiholeExport; plan: Record<string, number> }
export type PiholeResult = { result: Record<string, number>; notes: string[] }

export type PolicyTemplate = {
  id: string
  name: string
  description?: string
  lists?: { name: string; url: string; category?: string }[]
  deny?: string[]
  allow?: string[]
  upstreams?: string[]
  mode?: string
  security?: Record<string, unknown>
  groups?: { id: string; name: string; deny?: string[] }[]
}
export type ApplyResult = { tenant_id: string; tenant_name: string; ok: boolean; changes: string[]; error?: string }

export type TopoDevice = {
  id: string
  name: string
  ips: string[]
  vendor?: string
  kind: string
  kind_auto: boolean
  active: boolean
  isolated: boolean
  group?: string
  alerts: number
  queries: number
  blocked: number
  self?: boolean
}
export type TopoDest = { id: string; name: string; category: string; queries: number; blocked: number; devices: number }
export type TopologyResponse = {
  map: { devices: TopoDevice[]; destinations: TopoDest[]; links: { device: string; dest: string; queries: number; blocked: number }[] }
  upstreams: UpstreamStat[]
  gateway: string
  version: string
  history: boolean
  kinds: string[]
}

export type WebCategory = {
  id: string
  name: string
  description: string
  icon: string
  sources: { name: string; url: string; license: string; homepage: string }[]
  rules?: string[]
  global: boolean
  groups: string[]
  status: { loaded: boolean; rules: number; updated_at?: string; error?: string; stale?: { name: string; url: string; since: string }[] }
}
export type WebFilterState = {
  settings: { global: string[]; safesearch: boolean; youtube: string }
  categories: WebCategory[]
}
