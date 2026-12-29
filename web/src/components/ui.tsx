import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import type { AlertStatus, MitreTechnique, Severity } from "../lib/api";
import { formatNumber, formatPercent, riskLevel, SEVERITY_LABEL, STATUS_LABEL } from "../lib/format";

export function PageHeader(props: { title: string; subtitle?: ReactNode; actions?: ReactNode; breadcrumb?: ReactNode }) {
  return (
    <>
      {props.breadcrumb && <div className="breadcrumb">{props.breadcrumb}</div>}
      <div className="page-header">
        <div>
          <h1 className="page-title">{props.title}</h1>
          {props.subtitle && <div className="page-subtitle">{props.subtitle}</div>}
        </div>
        {props.actions && <div className="page-actions no-print">{props.actions}</div>}
      </div>
    </>
  );
}

export function Card(props: {
  title?: ReactNode;
  note?: ReactNode;
  actions?: ReactNode;
  flush?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${props.className ?? ""}`}>
      {(props.title || props.actions) && (
        <header className="card-header">
          <div>
            <h2 className="card-title">{props.title}</h2>
            {props.note && <div className="card-note">{props.note}</div>}
          </div>
          {props.actions}
        </header>
      )}
      <div className={`card-body ${props.flush ? "flush" : ""}`}>{props.children}</div>
    </section>
  );
}

export function Stat(props: { label: string; value: ReactNode; unit?: string; foot?: ReactNode }) {
  return (
    <div className="card stat">
      <div className="stat-label">{props.label}</div>
      <div className="stat-value">
        {props.value}
        {props.unit && <small> {props.unit}</small>}
      </div>
      {props.foot && <div className="stat-foot">{props.foot}</div>}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className="badge">
      <span className={`dot ${severity}`} />
      {SEVERITY_LABEL[severity] ?? severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: AlertStatus }) {
  const tone = status === "open" ? "critical" : status === "acknowledged" ? "medium" : "good";
  return (
    <span className="badge">
      <span className={`dot ${tone}`} />
      {STATUS_LABEL[status]}
    </span>
  );
}

export function HostStatus({ status }: { status: "online" | "offline" }) {
  return (
    <span className="badge">
      <span className={`dot ${status === "online" ? "good" : "info"}`} />
      {status === "online" ? "Çevrimiçi" : "Çevrimdışı"}
    </span>
  );
}

export function RiskBadge({ score }: { score: number }) {
  const level = riskLevel(score);
  return (
    <span className="badge" title={`Risk puanı ${score} / 100`}>
      <span className={`dot ${score === 0 ? "good" : level.severity}`} />
      <span className="num">{score}</span>
      <span className="muted">{level.label}</span>
    </span>
  );
}

export function StateBadge({ value, on, off }: { value: boolean | null | undefined; on: string; off: string }) {
  if (value === null || value === undefined) {
    return (
      <span className="badge">
        <span className="dot info" />
        Bilinmiyor
      </span>
    );
  }
  return (
    <span className="badge">
      <span className={`dot ${value ? "good" : "critical"}`} />
      {value ? on : off}
    </span>
  );
}

export function Meter({ value, digits = 0 }: { value: number | null | undefined; digits?: number }) {
  if (value === null || value === undefined) return <span className="muted">-</span>;
  const tone = value >= 90 ? "crit" : value >= 75 ? "warn" : "";
  return (
    <div className="meter">
      <div className="meter-track">
        <div className={`meter-fill ${tone}`} style={{ width: `${Math.min(100, Math.max(0, value))}%` }} />
      </div>
      <span className="meter-value">{formatPercent(value, digits)}</span>
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <div className="empty-title">{title}</div>
      {children && <div style={{ marginTop: 4 }}>{children}</div>}
    </div>
  );
}

export function Loading() {
  return (
    <div className="loading">
      <div className="spinner" role="status" aria-label="Yükleniyor" />
    </div>
  );
}

export function ErrorNotice({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="notice error">{error instanceof Error ? error.message : "Beklenmeyen bir hata oluştu"}</div>;
}

export function Segmented<T extends string | number>(props: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div className="segmented" role="group">
      {props.options.map((option) => (
        <button
          key={option.value}
          type="button"
          className={option.value === props.value ? "active" : ""}
          onClick={() => props.onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Pagination(props: { total: number; limit: number; offset: number; onChange: (offset: number) => void }) {
  const { total, limit, offset } = props;
  if (total === 0) return null;
  const from = offset + 1;
  const to = Math.min(total, offset + limit);
  return (
    <div className="pagination">
      <span className="num">
        {formatNumber(total)} kayıttan {formatNumber(from)} - {formatNumber(to)} arası
      </span>
      <div className="row">
        <button
          className="btn small icon"
          disabled={offset === 0}
          onClick={() => props.onChange(Math.max(0, offset - limit))}
          aria-label="Önceki sayfa"
        >
          <ChevronLeft size={15} />
        </button>
        <button
          className="btn small icon"
          disabled={to >= total}
          onClick={() => props.onChange(offset + limit)}
          aria-label="Sonraki sayfa"
        >
          <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}

export function Drawer(props: {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  footer?: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => event.key === "Escape" && props.onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [props]);

  return (
    <>
      <div className="drawer-backdrop" onClick={props.onClose} />
      <aside className="drawer" role="dialog" aria-modal="true">
        <header className="drawer-header">
          <div style={{ minWidth: 0 }}>
            <h2 className="card-title" style={{ fontSize: 15 }}>
              {props.title}
            </h2>
            {props.subtitle && <div className="card-note">{props.subtitle}</div>}
          </div>
          <button className="btn small icon" onClick={props.onClose} aria-label="Kapat">
            <X size={15} />
          </button>
        </header>
        <div className="drawer-body">{props.children}</div>
        {props.footer && <footer className="drawer-footer">{props.footer}</footer>}
      </aside>
    </>
  );
}

const DETAIL_LABELS: Record<string, string> = {
  origin: "Kaynak",
  failures: "Başarısız deneme",
  collector: "Toplayıcı",
  error: "Hata",
  protocol: "Protokol",
  uid: "Hesap kimliği",
  existing: "Önceden vardı",
  at: "Son çalışma",
  terminal: "Terminal",
  remote: "Uzaktan",
  assigned_to: "Sorumlu",
  value: "Değer",
  threshold: "Eşik",
  baseline_mean: "Olağan ortalama",
  zscore: "Z skoru",
  pid: "PID",
  name: "Ad",
  exe: "Dosya yolu",
  user: "Kullanıcı",
  remote_ip: "Uzak adres",
  remote_port: "Uzak port",
  process: "Süreç",
  port: "Port",
  ip: "Adres",
  path: "Dosya",
  action: "İşlem",
  old_sha256: "Önceki SHA-256",
  new_sha256: "Yeni SHA-256",
  device: "Aygıt",
  serial: "Seri no",
  mount: "Bağlama noktası",
  rule: "Kural",
  command: "Komut",
  location: "Konum",
  last_seen: "Son görülme",
  category: "Kategori",
  days_since: "Geçen gün",
  definitions_age_days: "İmza yaşı (gün)",
  agent_version: "Ajan sürümü",
  files: "Dosya sayısı",
  size: "Boyut (bayt)",
  source: "Günlük kaynağı",
  provider: "Sağlayıcı",
  event_id: "Olay kimliği",
  record_id: "Kayıt kimliği",
  level: "Düzey",
  kind: "Kayıt türü",
  address: "Kaynak adres",
  logon_type: "Oturum türü",
  actor: "İşlemi yapan",
  service: "Servis",
  group: "Grup",
  member: "Üye",
  unit: "Birim",
  count: "Adet",
  window_minutes: "Süre (dk)",
  samples: "Ardışık ölçüm",
  rate_per_hour: "Artış hızı (puan/saat)",
  minutes_left: "Kalan süre (dk)",
  fit: "Doğruya uyum (R kare)",
  skew_seconds: "Saat farkı (sn)",
  hosts: "Etkilenen bilgisayar",
  pattern: "Saldırı örüntüsü",
  users: "Farklı kullanıcı",
  indicator: "Gösterge",
  note: "Not",
  version: "Sürüm",
  old_version: "Önceki sürüm",
  new_version: "Yeni sürüm",
  vendor: "Yayıncı",
};

const MITRE_URL = "https://attack.mitre.org/techniques/";

export function MitreList({ items }: { items: MitreTechnique[] | undefined }) {
  if (!items?.length) return <span className="muted">Eşleşen teknik yok</span>;
  return (
    <span className="row" style={{ flexWrap: "wrap", gap: 6 }}>
      {items.map((item) => (
        <a
          key={item.id}
          className="badge mono"
          href={`${MITRE_URL}${item.id.replace(".", "/")}/`}
          target="_blank"
          rel="noreferrer"
          title={item.name}
        >
          {item.id}
        </a>
      ))}
    </span>
  );
}

export function Details({ data }: { data: Record<string, unknown> | null | undefined }) {
  const entries = Object.entries(data ?? {}).filter(([, value]) => value !== null && value !== "" && typeof value !== "object");
  if (entries.length === 0) return <div className="muted">Ek ayrıntı bulunmuyor.</div>;
  return (
    <dl className="dl">
      {entries.map(([key, value]) => (
        <div key={key} style={{ display: "contents" }}>
          <dt>{DETAIL_LABELS[key] ?? key}</dt>
          <dd className="mono">{String(value)}</dd>
        </div>
      ))}
    </dl>
  );
}
