import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { DownloadButton } from "../components/Assurance";
import { AssetDrawer, CriticalityBadge } from "../components/Estate";
import { Card, Empty, ErrorNotice, HostStatus, Loading, PageHeader, RiskBadge, Segmented } from "../components/ui";
import { useAuth } from "../lib/auth";
import { CRITICALITY_LABEL, filterAssets, type AssetRow, type Criticality } from "../lib/estate";
import { estateApi, type Group } from "../lib/estateApi";
import { formatDateTime, formatNumber, formatRelative } from "../lib/format";
import "./Governance.css";

type Tab = "assets" | "groups" | "stale";
const TABS: { value: Tab; label: string }[] = [
  { value: "assets", label: "Varlık Kaydı" },
  { value: "groups", label: "Gruplar" },
  { value: "stale", label: "Sessiz Bilgisayarlar" },
];

function Register() {
  const { isAdmin } = useAuth();
  const [text, setText] = useState("");
  const [level, setLevel] = useState<Criticality | "">("");
  const [editing, setEditing] = useState<AssetRow | null>(null);
  const assets = useQuery({ queryKey: ["estate", "assets"], queryFn: estateApi.assets, refetchInterval: 30_000 });
  const rows = filterAssets(assets.data ?? [], text, level);
  const missing = assets.data?.filter((row) => !row.recorded).length ?? 0;
  return (
    <Card
      title="Öncelik Sırası"
      note={
        assets.data
          ? `${formatNumber(assets.data.length)} bilgisayar${missing ? `, ${formatNumber(missing)} tanesinin varlık bilgisi girilmedi` : ""}`
          : "Öncelik, risk puanının kritiklikle ağırlıklandırılmış halidir"
      }
      actions={
        <div className="row" style={{ flexWrap: "wrap" }}>
          <input className="input" placeholder="Ad, adres, sahip veya yer" aria-label="Varlıklarda süz" value={text} onChange={(event) => setText(event.target.value)} />
          <select className="select" aria-label="Kritiklik" value={level} onChange={(event) => setLevel(event.target.value as Criticality | "")}>
            <option value="">Tüm düzeyler</option>
            {(Object.keys(CRITICALITY_LABEL) as Criticality[]).map((key) => (
              <option key={key} value={key}>
                {CRITICALITY_LABEL[key]}
              </option>
            ))}
          </select>
          <DownloadButton run={estateApi.assetsCsv}>CSV</DownloadButton>
        </div>
      }
      flush
    >
      <ErrorNotice error={assets.error} />
      {!assets.data ? (
        !assets.error && <Loading />
      ) : rows.length === 0 ? (
        <Empty title="Eşleşen bilgisayar yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Bilgisayar</th>
                <th>Öncelik</th>
                <th>Kritiklik</th>
                <th>Risk</th>
                <th className="right">Etkin uyarı</th>
                <th>Sahibi</th>
                <th>Yeri</th>
                <th>Demirbaş no</th>
                {isAdmin && <th aria-label="İşlemler" />}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.host_id}>
                  <td>
                    <Link to={`/hosts/${row.host_id}`} className="cell-title">
                      {row.name}
                    </Link>
                    <div className="cell-sub">{[row.ip_address, row.os_name].filter(Boolean).join(" · ")}</div>
                  </td>
                  <td>
                    <div className="gv-share" style={{ minWidth: 130 }}>
                      <div className="gv-bar">
                        <i className={row.priority >= 60 ? "critical" : row.priority >= 30 ? "medium" : "good"} style={{ width: `${row.priority}%` }} />
                      </div>
                      <b className="num">{row.priority}</b>
                    </div>
                  </td>
                  <td>
                    <CriticalityBadge value={row.criticality} />
                  </td>
                  <td>
                    <RiskBadge score={row.risk_score} />
                  </td>
                  <td className="right num">{formatNumber(row.active_alerts)}</td>
                  <td>{row.owner || <span className="muted">-</span>}</td>
                  <td>{row.location || <span className="muted">-</span>}</td>
                  <td className="mono">{row.asset_no || "-"}</td>
                  {isAdmin && (
                    <td className="right">
                      <button className="btn small" onClick={() => setEditing(row)}>
                        Düzenle
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && <AssetDrawer hostId={editing.host_id} name={editing.name} saved={editing} onClose={() => setEditing(null)} />}
    </Card>
  );
}

function Groups() {
  const groups = useQuery({ queryKey: ["estate", "groups"], queryFn: estateApi.groups, refetchInterval: 30_000 });
  const data = groups.data;
  const rows: Group[] = data ? [...data.groups, ...(data.untagged ? [data.untagged] : [])] : [];
  return (
    <Card title="Gruplar" note="Bilgisayar etiketlerine göre; birden çok etiketi olan bilgisayar her grupta sayılır" flush>
      <ErrorNotice error={groups.error} />
      {!data ? (
        !groups.error && <Loading />
      ) : data.groups.length === 0 ? (
        <Empty title="Henüz etiket yok">
          <Link to="/hosts">Bilgisayarlar</Link> sayfasında etiket verildiğinde gruplar burada görünür.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Grup</th>
                <th className="right">Bilgisayar</th>
                <th className="right">Çevrimiçi</th>
                <th className="right">Ortalama risk</th>
                <th>En yüksek risk</th>
                <th className="right">Kritik</th>
                <th className="right">Yüksek</th>
                <th className="right">Orta</th>
                <th className="right">Düşük</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.tag ?? " "}>
                  <td className="cell-title">{row.tag ?? <span className="muted">Etiketsiz</span>}</td>
                  <td className="right num">{formatNumber(row.hosts)}</td>
                  <td className="right num">{formatNumber(row.online)}</td>
                  <td className="right num">{formatNumber(row.average_risk, 1)}</td>
                  <td>
                    <RiskBadge score={row.highest_risk} />
                  </td>
                  {(["critical", "high", "medium", "low"] as const).map((severity) => (
                    <td className="right num" key={severity}>
                      {row.alerts[severity] ? (
                        <span className="badge">
                          <span className={`dot ${severity}`} /> {formatNumber(row.alerts[severity])}
                        </span>
                      ) : (
                        <span className="muted">0</span>
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Stale() {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const [days, setDays] = useState(30);
  const [chosen, setChosen] = useState<string[]>([]);
  const stale = useQuery({ queryKey: ["estate", "stale", days], queryFn: () => estateApi.stale(days) });
  const remove = useMutation({
    mutationFn: (ids: string[]) => estateApi.removeStale(days, ids),
    onSuccess: () => {
      setChosen([]);
      return Promise.all(["estate", "hosts", "overview", "workbench"].map((key) => client.invalidateQueries({ queryKey: [key] })));
    },
  });
  const rows = stale.data ?? [];
  // A row that disappeared since it was ticked must not be sent.
  const selected = chosen.filter((id) => rows.some((row) => row.host_id === id)).slice(0, 200);
  return (
    <Card
      title="Uzun Süredir Veri Göndermeyenler"
      note="Kullanımdan kalkan bilgisayarlar sayıları ve uyumluluk puanlarını bozar"
      actions={
        <div className="row" style={{ flexWrap: "wrap" }}>
          <Segmented
            value={days}
            options={[7, 30, 90].map((value) => ({ value, label: `${value} gün` }))}
            onChange={(value) => {
              setDays(value);
              setChosen([]);
            }}
          />
          {isAdmin && (
            <button
              className="btn small danger"
              disabled={!selected.length || remove.isPending}
              onClick={() => {
                if (window.confirm(`${selected.length} bilgisayar tüm ölçüm, olay ve uyarılarıyla birlikte kalıcı olarak silinecek. Devam edilsin mi?`)) remove.mutate(selected);
              }}
            >
              Seçilenleri sil ({selected.length})
            </button>
          )}
        </div>
      }
      flush
    >
      <ErrorNotice error={stale.error ?? remove.error} />
      {remove.data && (
        <div className="notice success" style={{ margin: 12 }}>
          {remove.data.removed} bilgisayar silindi{remove.data.kept ? `, ${remove.data.kept} tanesi bu arada veri gönderdiği için bırakıldı` : ""}.
        </div>
      )}
      {!stale.data ? (
        !stale.error && <Loading />
      ) : rows.length === 0 ? (
        <Empty title={`Son ${days} günde tüm bilgisayarlar veri gönderdi`} />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {isAdmin && <th aria-label="Seçim" />}
                <th>Bilgisayar</th>
                <th>Son veri</th>
                <th>Sahibi</th>
                <th>Yeri</th>
                <th>Kayıt tarihi</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.host_id}>
                  {isAdmin && (
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`${row.name} seç`}
                        checked={chosen.includes(row.host_id)}
                        onChange={() => setChosen((ids) => (ids.includes(row.host_id) ? ids.filter((id) => id !== row.host_id) : [...ids, row.host_id]))}
                      />
                    </td>
                  )}
                  <td>
                    <Link to={`/hosts/${row.host_id}`} className="cell-title">
                      {row.name}
                    </Link>
                    <div className="cell-sub">
                      <HostStatus status="offline" /> {row.os_name}
                    </div>
                  </td>
                  <td className="num">{row.last_seen ? `${formatRelative(row.last_seen)} (${formatDateTime(row.last_seen)})` : "Hiç veri göndermedi"}</td>
                  <td>{row.owner || "-"}</td>
                  <td>{row.location || "-"}</td>
                  <td className="num">{formatDateTime(row.enrolled_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function EstatePage() {
  const [tab, setTab] = useState<Tab>("assets");
  return (
    <>
      <PageHeader title="Varlıklar" subtitle="Bilgisayarların kime ait olduğu, işe etkisi, grupları ve artık veri göndermeyenler" />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "assets" && <Register />}
      {tab === "groups" && <Groups />}
      {tab === "stale" && <Stale />}
    </>
  );
}
