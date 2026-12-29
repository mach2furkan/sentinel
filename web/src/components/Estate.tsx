import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FilePlus2 } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { CRITICALITY_LABEL, CRITICALITY_WEIGHT, digestFile, type Criticality } from "../lib/estate";
import { estateApi, type AssetInput, type Suggestion } from "../lib/estateApi";
import { formatBytes, formatDate, formatDateTime, formatNumber, formatPercent, STATUS_LABEL } from "../lib/format";
import { minutesText, RESOLUTION_LABEL, type Resolution } from "../lib/governance";
import type { CaseDetail } from "../lib/workbenchApi";
import "../pages/Governance.css";
import "../pages/Workbench.css";
import { Card, Drawer, Empty, ErrorNotice, Loading } from "./ui";

const LEVELS = Object.keys(CRITICALITY_LABEL) as Criticality[];
const DOT: Record<Criticality, string> = { low: "info", normal: "good", high: "medium", critical: "critical" };

export function CriticalityBadge({ value }: { value: Criticality }) {
  return (
    <span className="badge">
      <span className={`dot ${DOT[value]}`} /> {CRITICALITY_LABEL[value]}
    </span>
  );
}

// Asset record of a computer ------------------------------------------------------------------------

export function AssetDrawer({ hostId, name, saved, onClose }: { hostId: string; name: string; saved: AssetInput; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState<AssetInput>({
    criticality: saved.criticality, owner: saved.owner, location: saved.location, asset_no: saved.asset_no, note: saved.note,
  });
  const save = useMutation({
    mutationFn: () => estateApi.saveAsset(hostId, form),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["estate"] });
      onClose();
    },
  });
  const text = (key: "owner" | "location" | "asset_no", label: string, max: number, hint?: string) => (
    <label className="field">
      <span className="field-label">{label}</span>
      <input className="input" maxLength={max} value={form[key]} onChange={(event) => setForm({ ...form, [key]: event.target.value })} />
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
  return (
    <Drawer
      title="Varlık Bilgisi"
      subtitle={name}
      onClose={onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="asset-form" disabled={save.isPending}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="asset-form"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        <label className="field">
          <span className="field-label">Kritiklik</span>
          <select className="select" value={form.criticality} onChange={(event) => setForm({ ...form, criticality: event.target.value as Criticality })}>
            {LEVELS.map((level) => (
              <option key={level} value={level}>
                {CRITICALITY_LABEL[level]} (risk × {formatNumber(CRITICALITY_WEIGHT[level], CRITICALITY_WEIGHT[level] % 1 ? 1 : 0)})
              </option>
            ))}
          </select>
          <span className="field-hint">Bilgisayar durursa iş ne kadar etkilenir? Öncelik, risk puanının bu ağırlıkla çarpımıdır.</span>
        </label>
        {text("owner", "Sahibi", 128, "Kişi veya birim")}
        {text("location", "Yeri", 128)}
        {text("asset_no", "Demirbaş no", 64)}
        <label className="field">
          <span className="field-label">Not</span>
          <textarea className="input" rows={3} maxLength={500} value={form.note} onChange={(event) => setForm({ ...form, note: event.target.value })} />
        </label>
      </form>
    </Drawer>
  );
}

export function HostAssetCard({ hostId, name }: { hostId: string; name: string }) {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState(false);
  const asset = useQuery({ queryKey: ["estate", "asset", hostId], queryFn: () => estateApi.asset(hostId), refetchInterval: 60_000 });
  const data = asset.data;
  if (!data) return <ErrorNotice error={asset.error} />;
  return (
    <div className="no-print" style={{ margin: "16px 0" }}>
      <Card
        title="Varlık Bilgisi"
        note={data.updated_at ? `${data.updated_by} · ${formatDateTime(data.updated_at)}` : "Henüz kaydedilmedi"}
        actions={
          isAdmin && (
            <button className="btn small" onClick={() => setEditing(true)}>
              Düzenle
            </button>
          )
        }
      >
        <dl className="dl" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, max-content) minmax(180px, 1fr))" }}>
          <dt>Kritiklik</dt>
          <dd>
            <CriticalityBadge value={data.criticality} />
          </dd>
          <dt>Öncelik</dt>
          <dd className="num">{data.priority} / 100</dd>
          <dt>Sahibi</dt>
          <dd>{data.owner || "-"}</dd>
          <dt>Yeri</dt>
          <dd>{data.location || "-"}</dd>
          <dt>Demirbaş no</dt>
          <dd className="mono">{data.asset_no || "-"}</dd>
          {data.note && (
            <>
              <dt>Not</dt>
              <dd>{data.note}</dd>
            </>
          )}
        </dl>
        {editing && <AssetDrawer hostId={hostId} name={name} saved={data} onClose={() => setEditing(false)} />}
      </Card>
    </div>
  );
}

// Earlier alerts of the same rule -------------------------------------------------------------------------

export function EarlierAlerts({ alertId }: { alertId: number }) {
  const history = useQuery({ queryKey: ["alert", alertId, "history"], queryFn: () => estateApi.history(alertId) });
  const data = history.data;
  return (
    <>
      <div className="section-title">Önceki Benzer Uyarılar</div>
      <ErrorNotice error={history.error} />
      {!data ? (
        !history.error && <div className="muted">Yükleniyor…</div>
      ) : data.total === 0 ? (
        <div className="muted">Bu kural daha önce uyarı üretmedi.</div>
      ) : (
        <>
          <dl className="dl">
            <dt>Aynı kuraldan</dt>
            <dd className="num">
              {formatNumber(data.total)} uyarı, {formatNumber(data.same_host)} tanesi bu bilgisayarda
            </dd>
            <dt>Sonuçları</dt>
            <dd>
              {(Object.entries(data.outcomes) as [Resolution, number][]).map(([key, count]) => `${RESOLUTION_LABEL[key]}: ${count}`).join(", ") ||
                "Hiçbirine kapatma nedeni yazılmadı"}
            </dd>
            <dt>Ortanca kapatma süresi</dt>
            <dd className="num">{data.median_minutes === null ? "-" : minutesText(data.median_minutes)}</dd>
          </dl>
          <ul className="mini-timeline">
            {data.recent.map((item) => (
              <li key={item.id}>
                <span className={`dot ${item.resolution === "true_positive" ? "critical" : item.status === "resolved" ? "good" : "medium"}`} />
                <span className="num">{formatDate(item.first_seen)}</span>
                <span className="truncate">
                  <Link to={`/alerts/${item.id}/report`}>{item.hostname}</Link>:{" "}
                  {item.resolution ? RESOLUTION_LABEL[item.resolution] : (STATUS_LABEL[item.status as keyof typeof STATUS_LABEL] ?? item.status)}
                  {item.resolved_by && item.resolved_by !== "sistem" ? ` (${item.resolved_by})` : ""}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

// Response trend ------------------------------------------------------------------------------------------------

export function ResponseTrend() {
  const trend = useQuery({ queryKey: ["sla", "trend"], queryFn: () => estateApi.trend(12), refetchInterval: 300_000 });
  const weeks = trend.data ?? [];
  const most = Math.max(1, ...weeks.map((week) => week.opened));
  return (
    <Card title="Haftalık Müdahale Eğilimi" note="Son 12 hafta; süreler ortancadır ve kendiliğinden kapanan uyarılar kapatma süresine katılmaz" flush>
      <ErrorNotice error={trend.error} />
      {!trend.data ? (
        !trend.error && <Loading />
      ) : weeks.every((week) => week.opened === 0) ? (
        <Empty title="Bu dönemde uyarı yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Hafta başı</th>
                <th>Açılan uyarı</th>
                <th className="right">İncelemeye alma</th>
                <th className="right">Kapatma</th>
                <th className="right">Kişinin kapattığı</th>
                <th className="right">Yanlış alarm</th>
              </tr>
            </thead>
            <tbody>
              {[...weeks].reverse().map((week) => (
                <tr key={week.start}>
                  <td className="num">{formatDate(week.start)}</td>
                  <td>
                    <div className="gv-share">
                      <div className="gv-bar">
                        <i style={{ width: `${(week.opened * 100) / most}%`, background: "var(--series-1)" }} />
                      </div>
                      <b className="num">{formatNumber(week.opened)}</b>
                    </div>
                  </td>
                  <td className="right num">{minutesText(week.ack_minutes)}</td>
                  <td className="right num">{minutesText(week.resolve_minutes)}</td>
                  <td className="right num">{formatNumber(week.resolved)}</td>
                  <td className="right num">{formatPercent(week.false_share)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

// Threshold suggestions --------------------------------------------------------------------------------------------

/** The sign for percent stands in front of the number in Turkish, every other unit behind it. */
const measured = (value: number, unit: string, digits = 0) => (unit === "%" ? formatPercent(value, digits) : `${formatNumber(value, digits)} ${unit}`);

const ADVICE: Record<Suggestion["action"], { label: string; dot: string }> = {
  raise: { label: "Yükseltin", dot: "medium" },
  lower: { label: "Düşürün", dot: "medium" },
  profile: { label: "Profil tanımlayın", dot: "medium" },
  keep: { label: "Uygun", dot: "good" },
  none: { label: "Veri yok", dot: "info" },
};

export function ThresholdSuggestions({ onApply }: { onApply?: (key: string, value: number) => void }) {
  const suggestions = useQuery({ queryKey: ["thresholds", "suggestions"], queryFn: estateApi.suggestions, staleTime: 60_000 });
  const [applied, setApplied] = useState<string[]>([]);
  const data = suggestions.data;
  return (
    <Card title="Eşik Önerileri" note={`Son ${data?.days ?? 7} günün ölçümleri ve son 90 günde kapatılırken seçilen nedenlerle karşılaştırılır`} flush>
      <ErrorNotice error={suggestions.error} />
      {!data ? (
        !suggestions.error && <Loading />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Ölçüm</th>
                <th className="right">Eşik</th>
                <th className="right" title="En yoğun bilgisayarın, zamanın yüzde 99'unda altında kaldığı değer">
                  %99 düzeyi
                </th>
                <th className="right">Uyarı (30 gün)</th>
                <th>Öneri</th>
                {onApply && <th aria-label="İşlemler" />}
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={item.key}>
                  <td className="cell-title">{item.label}</td>
                  <td className="right num">{measured(item.current, item.unit)}</td>
                  <td className="right num">{item.p99 === null ? "-" : measured(item.p99, item.unit, 1)}</td>
                  <td className="right num">{formatNumber(item.alerts)}</td>
                  <td className="wb-wrap">
                    <span className="badge">
                      <span className={`dot ${ADVICE[item.action].dot}`} /> {ADVICE[item.action].label}
                      {item.value !== null && `: ${measured(item.value, item.unit)}`}
                    </span>
                    <div className="cell-sub">{item.reason}</div>
                  </td>
                  {onApply && (
                    <td className="right">
                      {item.value !== null && (
                        <button
                          type="button"
                          className="btn small"
                          disabled={applied.includes(item.key)}
                          title="Değeri aşağıdaki forma yazar; Kaydet'e basılana kadar geçerli olmaz"
                          onClick={() => {
                            onApply(item.key, item.value as number);
                            setApplied([...applied, item.key]);
                          }}
                        >
                          {applied.includes(item.key) ? "Forma yazıldı" : "Forma yaz"}
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

// Evidence of a case ------------------------------------------------------------------------------------------------------

export function CaseEvidence({ item }: { item: CaseDetail }) {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [note, setNote] = useState("");
  const [share, setShare] = useState(0);
  const add = useMutation({
    mutationFn: async (file: File) => {
      setShare(0);
      const sha256 = await digestFile(file, setShare);
      return estateApi.addEvidence(item.id, { name: file.name, size: file.size, sha256, note });
    },
    onSuccess: () => {
      setNote("");
      return client.invalidateQueries({ queryKey: ["cases"] });
    },
  });
  return (
    <Card title={`Deliller (${item.evidence.length})`} note="Dosya sunucuya gönderilmez; adı, boyutu ve SHA-256 özeti kaydedilir ve sonradan değiştirilemez" flush>
      {item.evidence.length === 0 ? (
        <Empty title="Delil kaydı yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Dosya</th>
                <th className="right">Boyut</th>
                <th>SHA-256</th>
                <th>Kaydeden</th>
              </tr>
            </thead>
            <tbody>
              {item.evidence.map((entry) => (
                <tr key={entry.id}>
                  <td className="wb-wrap">
                    <div className="cell-title">{entry.name}</div>
                    {entry.note && <div className="cell-sub">{entry.note}</div>}
                  </td>
                  <td className="right num" style={{ whiteSpace: "nowrap" }} title={`${formatNumber(entry.size)} bayt`}>
                    {formatBytes(entry.size)}
                  </td>
                  <td className="mono" style={{ wordBreak: "break-all", whiteSpace: "normal", minWidth: 260 }}>
                    {entry.sha256}
                  </td>
                  <td>
                    {entry.added_by}
                    <div className="cell-sub num">{formatDateTime(entry.added_at)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {isAdmin && (
        <div className="wb-form no-print" style={{ padding: 16 }}>
          <ErrorNotice error={add.error} />
          <div className="gv-inline">
            <label className="field" style={{ flex: "1 1 260px" }}>
              <span className="field-label">Açıklama (isteğe bağlı)</span>
              <input className="input" maxLength={500} value={note} disabled={add.isPending} placeholder="Nereden, nasıl alındı?" onChange={(event) => setNote(event.target.value)} />
            </label>
            <button className="btn" type="button" disabled={add.isPending} onClick={() => input.current?.click()}>
              <FilePlus2 size={14} /> {add.isPending ? `Özet hesaplanıyor ${formatPercent(share * 100)}` : "Dosya seç"}
            </button>
            <input
              ref={input}
              type="file"
              hidden
              aria-label="Delil dosyası"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (file) add.mutate(file);
              }}
            />
          </div>
        </div>
      )}
    </Card>
  );
}
