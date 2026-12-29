import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileText } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, query, type Alert, type Page } from "../lib/api";
import { useAuth } from "../lib/auth";
import { bulkMessage } from "../lib/respond";
import { assignAlert, bulkAlerts, listUsers, type BulkAction } from "../lib/respondApi";
import { categoryLabel, CATEGORY_LABEL, formatDateTime, formatRelative, SEVERITY_LABEL } from "../lib/format";
import { RESOLUTION_LABEL, type Resolution } from "../lib/governance";
import { EvidenceSection } from "./AlertEvidence";
import { ResolutionSelect } from "./Governance";
import "../pages/Respond.css";
import { Details, Drawer, Empty, ErrorNotice, Loading, MitreList, Pagination, SeverityBadge, StatusBadge } from "./ui";

const LIMIT = 25;
const MUTE_OPTIONS = [
  { hours: 1, label: "1 saat" },
  { hours: 8, label: "8 saat" },
  { hours: 24, label: "1 gün" },
  { hours: 168, label: "7 gün" },
];
const ALERT_CATEGORIES = ["performance", "anomaly", "process", "network", "security", "integrity", "usb", "log", "session", "agent", "custom"];

const ALERT_VIEWS = ["alerts", "alert", "overview", "hosts", "host", "sla", "executive"];

/** Who works on the alert. Administrators choose among the administrators; others read it. */
function Owner({ alert }: { alert: Alert }) {
  const { isAdmin } = useAuth();
  const queryClient = useQueryClient();
  const [owner, setOwner] = useState(alert.assigned_to);
  const editable = isAdmin && alert.status !== "resolved";
  const users = useQuery({ queryKey: ["users"], queryFn: listUsers, enabled: editable });
  const assign = useMutation({
    mutationFn: (username: string | null) => assignAlert(alert.id, username),
    onSuccess: (updated) => {
      setOwner(updated.assigned_to);
      for (const key of ALERT_VIEWS) queryClient.invalidateQueries({ queryKey: [key] });
    },
  });
  if (!editable) return <>{owner ?? <span className="muted">Atanmamış</span>}</>;
  const admins = (users.data ?? []).filter((user) => user.role === "admin").map((user) => user.username);
  // An owner who has since been deleted or lost the role is still the owner until someone changes it.
  const options = owner && !admins.includes(owner) ? [owner, ...admins] : admins;
  return (
    <>
      <select
        className="select"
        value={owner ?? ""}
        disabled={assign.isPending || !users.data}
        onChange={(event) => assign.mutate(event.target.value || null)}
        aria-label="Sorumlu"
      >
        <option value="">Atanmamış</option>
        {options.map((username) => (
          <option key={username} value={username}>
            {username}
          </option>
        ))}
      </select>
      <ErrorNotice error={assign.error ?? users.error} />
    </>
  );
}

export function AlertDrawer({ alert, onClose }: { alert: Alert; onClose: () => void }) {
  const { isAdmin } = useAuth();
  const queryClient = useQueryClient();
  const [resolution, setResolution] = useState<Resolution | "">("");
  const transition = useMutation({
    mutationFn: (action: "acknowledge" | "resolve") =>
      api.post<Alert>(`/alerts/${alert.id}/${action}`, action === "resolve" ? { resolution: resolution || null } : undefined),
    onSuccess: () => {
      for (const key of ALERT_VIEWS) queryClient.invalidateQueries({ queryKey: [key] });
      onClose();
    },
  });
  const [muteHours, setMuteHours] = useState(8);
  const mute = useMutation({
    mutationFn: () =>
      api.post("/mutes", {
        rule_prefix: alert.rule_key,
        host_id: alert.host_id,
        hours: muteHours,
        reason: `Uyarı ayrıntısından susturuldu: ${alert.title}`,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["mutes"] }),
  });

  return (
    <Drawer
      title={alert.title}
      subtitle={`${categoryLabel(alert.category)} uyarısı`}
      onClose={onClose}
      footer={
        isAdmin &&
        alert.status !== "resolved" && (
          <>
            {alert.status === "open" && (
              <button className="btn" disabled={transition.isPending} onClick={() => transition.mutate("acknowledge")}>
                İncelemeye Al
              </button>
            )}
            <ResolutionSelect value={resolution} onChange={setResolution} />
            <button className="btn primary" disabled={transition.isPending} onClick={() => transition.mutate("resolve")}>
              Uyarıyı Kapat
            </button>
          </>
        )
      }
    >
      <ErrorNotice error={transition.error ?? mute.error} />
      <div className="row" style={{ marginBottom: 14 }}>
        <SeverityBadge severity={alert.severity} />
        <StatusBadge status={alert.status} />
        <span className="toolbar-spacer" />
        <Link className="btn small" to={`/alerts/${alert.id}/report`} onClick={onClose}>
          <FileText size={14} /> Olay Raporu
        </Link>
      </div>
      <p>{alert.description}</p>

      <div className="section-title">Genel Bilgiler</div>
      <dl className="dl">
        <dt>Bilgisayar</dt>
        <dd>
          <Link to={`/hosts/${alert.host_id}`} onClick={onClose}>
            {alert.hostname ?? alert.host_id}
          </Link>
        </dd>
        <dt>İlk görülme</dt>
        <dd className="num">{formatDateTime(alert.first_seen)}</dd>
        <dt>Son görülme</dt>
        <dd className="num">{formatDateTime(alert.last_seen)}</dd>
        <dt>Tekrar sayısı</dt>
        <dd className="num">{alert.count}</dd>
        <dt>Kural</dt>
        <dd className="mono">{alert.rule_key}</dd>
        <dt>Sorumlu</dt>
        <dd>
          <Owner alert={alert} />
        </dd>
        {alert.acknowledged_by && (
          <>
            <dt>İnceleyen</dt>
            <dd>{alert.acknowledged_by}</dd>
          </>
        )}
        {alert.escalated_at && (
          <>
            <dt>Yükseltildi</dt>
            <dd>{formatDateTime(alert.escalated_at)} (süresinde ele alınmadı)</dd>
          </>
        )}
        {alert.resolved_at && (
          <>
            <dt>Kapatılma</dt>
            <dd>
              {formatDateTime(alert.resolved_at)} ({alert.resolved_by})
            </dd>
            {alert.resolution && (
              <>
                <dt>Kapanış nedeni</dt>
                <dd>{RESOLUTION_LABEL[alert.resolution]}</dd>
              </>
            )}
          </>
        )}
      </dl>

      <EvidenceSection alertId={alert.id} />

      <div className="section-title">MITRE ATT&amp;CK</div>
      <MitreList items={alert.mitre} />

      <div className="section-title">Teknik Ayrıntılar</div>
      <Details data={alert.details} />

      {isAdmin && (
        <>
          <div className="section-title">Kuralı Sustur</div>
          {mute.isSuccess ? (
            <div className="notice success">
              Kural bu bilgisayar için susturuldu. Susturmalar Tespit Kuralları sayfasından kaldırılabilir.
            </div>
          ) : (
            <div className="row" style={{ gap: 8 }}>
              <select
                className="select"
                value={muteHours}
                onChange={(event) => setMuteHours(Number(event.target.value))}
                aria-label="Susturma süresi"
              >
                {MUTE_OPTIONS.map((option) => (
                  <option key={option.hours} value={option.hours}>
                    {option.label}
                  </option>
                ))}
              </select>
              <button className="btn" disabled={mute.isPending} onClick={() => mute.mutate()}>
                Bu bilgisayarda sustur
              </button>
            </div>
          )}
          <p className="muted" style={{ marginTop: 8 }}>
            Susturma süresince bu kural bu bilgisayarda yeni uyarı üretmez. Süre dolunca kural kendiliğinden yeniden
            etkinleşir.
          </p>
        </>
      )}
    </Drawer>
  );
}

export function AlertsPanel({ hostId }: { hostId?: string }) {
  const [status, setStatus] = useState("active");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<Alert | null>(null);
  const [assignee, setAssignee] = useState("");
  const { isAdmin, user } = useAuth();
  const queryClient = useQueryClient();
  const [checked, setChecked] = useState<ReadonlySet<number>>(new Set());
  const [resolution, setResolution] = useState<Resolution | "">("");

  const filters = { status, severity, category, host_id: hostId, assignee };
  const alerts = useQuery({
    queryKey: ["alerts", filters, offset],
    queryFn: () => api.get<Page<Alert>>(`/alerts${query({ ...filters, limit: LIMIT, offset })}`),
    refetchInterval: 30_000,
  });

  const bulk = useMutation({
    mutationFn: ({ action, ids }: { action: BulkAction; ids: number[] }) =>
      bulkAlerts(ids, action, action === "assign" ? (user?.username ?? null) : null, action === "resolve" ? resolution || null : null),
    onSuccess: () => {
      setChecked(new Set());
      for (const key of ALERT_VIEWS) queryClient.invalidateQueries({ queryKey: [key] });
    },
  });

  // Only alerts of the visible page that can still change take part; a refresh may have removed some.
  const selectable = (alerts.data?.items ?? []).filter((alert) => alert.status !== "resolved").map((alert) => alert.id);
  const chosen = selectable.filter((id) => checked.has(id));
  const toggle = (ids: number[], on: boolean) => {
    const next = new Set(checked);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setChecked(next);
  };
  const turn = (next: number) => {
    setOffset(next);
    setChecked(new Set());
  };
  const apply = (action: BulkAction) => {
    if (action === "resolve" && !window.confirm(`Seçilen ${chosen.length} uyarı kapatılsın mı?`)) return;
    bulk.mutate({ action, ids: chosen });
  };

  const change = (setter: (value: string) => void) => (event: React.ChangeEvent<HTMLSelectElement>) => {
    setter(event.target.value);
    turn(0);
    bulk.reset();
  };

  return (
    <section className="card">
      <div className="toolbar">
        <select className="select" value={status} onChange={change(setStatus)} aria-label="Durum">
          <option value="active">Etkin uyarılar</option>
          <option value="open">Açık</option>
          <option value="acknowledged">İnceleniyor</option>
          <option value="resolved">Kapatıldı</option>
          <option value="">Tümü</option>
        </select>
        <select className="select" value={severity} onChange={change(setSeverity)} aria-label="Önem derecesi">
          <option value="">Tüm önem dereceleri</option>
          {(["critical", "high", "medium", "low"] as const).map((value) => (
            <option key={value} value={value}>
              {SEVERITY_LABEL[value]}
            </option>
          ))}
        </select>
        <select className="select" value={category} onChange={change(setCategory)} aria-label="Kategori">
          <option value="">Tüm kategoriler</option>
          {ALERT_CATEGORIES.map((value) => (
            <option key={value} value={value}>
              {CATEGORY_LABEL[value]}
            </option>
          ))}
        </select>
        <select className="select" value={assignee} onChange={change(setAssignee)} aria-label="Sorumlu">
          <option value="">Tüm sorumlular</option>
          <option value="me">Bana atananlar</option>
          <option value="none">Atanmamış</option>
        </select>
        <span className="toolbar-spacer" />
        <button
          className="btn"
          onClick={() => api.download(`/reports/alerts.csv${query(filters)}`, "sentinel-uyarilar.csv")}
        >
          <Download size={15} /> CSV Dışa Aktar
        </button>
      </div>

      {isAdmin && chosen.length > 0 && (
        <div className="toolbar bulk-bar" role="group" aria-label="Seçilen uyarılar">
          <b>{chosen.length} uyarı seçildi</b>
          <button className="btn small" disabled={bulk.isPending} onClick={() => apply("acknowledge")}>
            Seçilenleri incelemeye al
          </button>
          <ResolutionSelect value={resolution} onChange={setResolution} />
          <button className="btn small" disabled={bulk.isPending} onClick={() => apply("resolve")}>
            Seçilenleri kapat
          </button>
          <button className="btn small" disabled={bulk.isPending} onClick={() => apply("assign")}>
            Seçilenleri bana ata
          </button>
        </div>
      )}
      <ErrorNotice error={alerts.error ?? bulk.error} />
      {bulk.data && (
        <div className="notice success" role="status">
          {bulkMessage(bulk.data)}
        </div>
      )}
      {alerts.isLoading ? (
        <Loading />
      ) : !alerts.data?.items.length ? (
        <Empty title="Uyarı bulunmuyor">Seçilen ölçütlere uyan bir uyarı kaydı yok.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {isAdmin && (
                  <th className="check-cell">
                    <input
                      type="checkbox"
                      aria-label="Sayfadaki uyarıların tümünü seç"
                      disabled={selectable.length === 0}
                      checked={selectable.length > 0 && chosen.length === selectable.length}
                      onChange={(event) => toggle(selectable, event.target.checked)}
                    />
                  </th>
                )}
                <th>Önem</th>
                <th>Uyarı</th>
                {!hostId && <th>Bilgisayar</th>}
                <th>Kategori</th>
                <th>Durum</th>
                <th>Sorumlu</th>
                <th>Son Görülme</th>
              </tr>
            </thead>
            <tbody>
              {alerts.data.items.map((alert) => (
                <tr key={alert.id} className="clickable" onClick={() => setSelected(alert)}>
                  {isAdmin && (
                    <td className="check-cell" onClick={(event) => event.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={`${alert.title} uyarısını seç`}
                        disabled={alert.status === "resolved"}
                        checked={checked.has(alert.id) && alert.status !== "resolved"}
                        onChange={(event) => toggle([alert.id], event.target.checked)}
                      />
                    </td>
                  )}
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td style={{ maxWidth: 460 }}>
                    <div className="cell-title truncate">{alert.title}</div>
                    <div className="cell-sub truncate">{alert.description}</div>
                  </td>
                  {!hostId && <td>{alert.hostname}</td>}
                  <td>{categoryLabel(alert.category)}</td>
                  <td>
                    <StatusBadge status={alert.status} />
                  </td>
                  <td>{alert.assigned_to ?? <span className="muted">-</span>}</td>
                  <td className="num" title={formatDateTime(alert.last_seen)}>
                    {formatRelative(alert.last_seen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pagination total={alerts.data?.total ?? 0} limit={LIMIT} offset={offset} onChange={turn} />
      {selected && <AlertDrawer alert={selected} onClose={() => setSelected(null)} />}
    </section>
  );
}
