import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { TimeChart, type ChartPoint } from "../components/Chart";
import { Card, Empty, ErrorNotice, HostStatus, Loading, PageHeader, Segmented, Stat } from "../components/ui";
import { api, type AuthWatch, type RuleActivity, type SystemHealth } from "../lib/api";
import { categoryLabel, formatBytes, formatDateTime, formatDuration, formatNumber, formatRelative, formatUptime, SEVERITY_LABEL } from "../lib/format";

import { collectorCell } from "../lib/respond";
import { getFleetAgentStatus } from "../lib/respondApi";

type Tab = "rules" | "auth" | "health";

const TABS: { value: Tab; label: string }[] = [
  { value: "rules", label: "Kural Etkinliği" },
  { value: "auth", label: "Kimlik Doğrulama" },
  { value: "health", label: "Sunucu Sağlığı" },
];
const DAYS = [
  { value: 1, label: "1 gün" },
  { value: 7, label: "7 gün" },
  { value: 30, label: "30 gün" },
];
const HOURS = [
  { value: 24, label: "24 saat" },
  { value: 72, label: "3 gün" },
  { value: 168, label: "7 gün" },
];
const KIND_LABEL: Record<string, string> = {
  auth_failure: "Başarısız oturum açma",
  account_locked: "Hesap kilitlendi",
  account_created: "Hesap oluşturuldu",
  account_deleted: "Hesap silindi",
  group_changed: "Grup üyeliği değişti",
  audit_cleared: "Denetim günlüğü temizlendi",
  audit_policy_changed: "Denetim ilkesi değişti",
  privilege_use: "Yetkili komut çalıştırıldı",
};
const GROUP_LABEL: Record<string, string> = { ingest: "Ajan raporları", agent: "Ajan kaydı", api: "Panel istekleri", web: "Panel dosyaları" };
const kindLabel = (kind: string) => KIND_LABEL[kind] ?? kind;
const ms = (value: number | null | undefined) => (value === null || value === undefined ? "-" : `${formatNumber(value, value < 10 ? 1 : 0)} ms`);

function RulesTab() {
  const [days, setDays] = useState(7);
  const activity = useQuery({
    queryKey: ["fleet", "rule-activity", days],
    queryFn: () => api.get<RuleActivity>(`/fleet/rule-activity?days=${days}`),
    refetchInterval: 30_000,
  });
  const data = activity.data;
  if (!data) return activity.error ? <ErrorNotice error={activity.error} /> : <Loading />;

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Açılan uyarı" value={formatNumber(data.alerts)} foot={`Son ${data.days} gün`} />
        <Stat label="Tetiklenen kural" value={`${data.rules_fired} / ${data.rules_total}`} foot="Katalogdaki kurallar" />
        <Stat label="Sessiz kural" value={formatNumber(data.rules_silent)} foot="Bu dönemde hiç tetiklenmedi" />
        <Stat label="Dalgalı kural" value={formatNumber(data.flapping)} foot="Sık açılıp 10 dakika içinde kendiliğinden kapanan" />
      </div>
      <Card
        title="Kurallara Göre Uyarılar"
        note="Kayıtlı uyarılardan hesaplanır. Dalgalı kurallar eşik ayarı için adaydır."
        actions={<Segmented value={days} onChange={setDays} options={DAYS} />}
        flush
      >
        {data.items.length === 0 ? (
          <Empty title="Bu dönemde uyarı açılmadı" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Kural</th>
                  <th>Önem</th>
                  <th>Durum</th>
                  <th className="right">Açılma</th>
                  <th className="right">Bilgisayar</th>
                  <th className="right">Etkin</th>
                  <th className="right">Kendiliğinden</th>
                  <th className="right">Yönetici</th>
                  <th className="right">Ortanca süre</th>
                  <th>Son</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => (
                  <tr key={item.key}>
                    <td>
                      <div className="cell-title">{item.title}</div>
                      <div className="cell-sub mono">
                        {item.key}
                        {item.category && ` · ${categoryLabel(item.category)}`}
                      </div>
                    </td>
                    <td>{SEVERITY_LABEL[item.severity as keyof typeof SEVERITY_LABEL] ?? "-"}</td>
                    <td>
                      {item.flapping && (
                        <span className="badge">
                          <span className="dot medium" />
                          Dalgalı
                        </span>
                      )}{" "}
                      {item.muted && <span className="badge">Susturulmuş</span>}
                      {!item.flapping && !item.muted && <span className="muted">Olağan</span>}
                    </td>
                    <td className="right num">{item.fired}</td>
                    <td className="right num">{item.hosts}</td>
                    <td className="right num">{item.active}</td>
                    <td className="right num">{item.closed_by_system}</td>
                    <td className="right num">{item.closed_by_operator}</td>
                    <td className="right num">{formatDuration(item.median_open_seconds)}</td>
                    <td className="num">{formatRelative(item.last_fired)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

function AuthTab() {
  const [hours, setHours] = useState(24);
  const watch = useQuery({
    queryKey: ["fleet", "auth", hours],
    queryFn: () => api.get<AuthWatch>(`/fleet/auth?hours=${hours}`),
    refetchInterval: 30_000,
  });
  const data = watch.data;
  const points = useMemo<ChartPoint[]>(
    () => (data?.points ?? []).map((point) => ({ t: new Date(point.t).getTime(), failures: point.failures, other: point.other })),
    [data],
  );
  if (!data) return watch.error ? <ErrorNotice error={watch.error} /> : <Loading />;

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Başarısız oturum açma" value={formatNumber(data.failures)} foot={`Son ${data.hours} saat · ${formatNumber(data.total - data.failures)} hesap olayı`} />
        <Stat label="Hedeflenen kullanıcı" value={formatNumber(data.users.length)} foot="En çok denenen ilk 10" />
        <Stat label="Parola püskürtme" value={formatNumber(data.spray.length)} foot="5 ve üzeri kullanıcı deneyen adres" />
        <Stat label="Kaba kuvvet" value={formatNumber(data.brute.length)} foot="Aynı hesaba 10 ve üzeri deneme" />
      </div>
      {(data.spray.length > 0 || data.brute.length > 0) && (
        <div className="notice error">
          {data.spray.map((item) => (
            <div key={`s-${item.address}`}>
              <b className="mono">{item.address}</b> adresi {item.users} farklı kullanıcıyı denedi ({item.failures} başarısız deneme).
            </div>
          ))}
          {data.brute.map((item) => (
            <div key={`b-${item.user}-${item.address}`}>
              <b>{item.user}</b> hesabına {item.address ? <span className="mono">{item.address}</span> : "bilinmeyen adres"} üzerinden{" "}
              {item.failures} başarısız deneme yapıldı.
            </div>
          ))}
        </div>
      )}
      <Card
        title="Oturum Açma ve Hesap Olayları"
        note="Ajanların işletim sistemi günlüklerinden okuduğu kayıtlar"
        actions={<Segmented value={hours} onChange={setHours} options={HOURS} />}
      >
        {data.total === 0 ? (
          <Empty title="Bu aralıkta kayıt yok">
            Ajanlar bu sürede başarısız oturum açma ya da hesap değişikliği bildirmedi. Windows güvenlik günlüğünü okumak için ajanın
            yönetici yetkisiyle çalışması gerekir.
          </Empty>
        ) : (
          <TimeChart
            points={points}
            series={[
              { key: "failures", label: "Başarısız oturum açma", color: "var(--critical)" },
              { key: "other", label: "Hesap ve yetki olayı", color: "var(--series-1)" },
            ]}
            format={(value) => formatNumber(value)}
            height={200}
            area
          />
        )}
      </Card>
      {data.total > 0 && (
        <>
          <div className="grid cols-2">
            <Card title="En Çok Hedeflenen Kullanıcılar" flush>
              <table className="table">
                <thead>
                  <tr>
                    <th>Kullanıcı</th>
                    <th className="right">Başarısız</th>
                    <th className="right">Adres</th>
                    <th className="right">Bilgisayar</th>
                    <th>Son</th>
                  </tr>
                </thead>
                <tbody>
                  {data.users.map((item) => (
                    <tr key={item.user}>
                      <td className="mono">{item.user}</td>
                      <td className="right num">{item.failures}</td>
                      <td className="right num">{item.addresses}</td>
                      <td className="right num">{item.hosts}</td>
                      <td className="num">{formatRelative(item.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
            <Card title="Kaynak Adresler" flush>
              <table className="table">
                <thead>
                  <tr>
                    <th>Adres</th>
                    <th>Kapsam</th>
                    <th className="right">Başarısız</th>
                    <th className="right">Kullanıcı</th>
                    <th>Son</th>
                  </tr>
                </thead>
                <tbody>
                  {data.addresses.map((item) => (
                    <tr key={item.address}>
                      <td className="mono">{item.address}</td>
                      <td>{item.scope === "public" ? "İnternet" : "İç ağ"}</td>
                      <td className="right num">{item.failures}</td>
                      <td className="right num">{item.users}</td>
                      <td className="num">{formatRelative(item.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
          <Card title="Son Kayıtlar" flush>
            <table className="table">
              <thead>
                <tr>
                  <th>Zaman</th>
                  <th>Bilgisayar</th>
                  <th>Olay</th>
                  <th>Kullanıcı</th>
                  <th>Adres</th>
                </tr>
              </thead>
              <tbody>
                {data.recent.map((item, index) => (
                  <tr key={index}>
                    <td className="num">{formatDateTime(item.t)}</td>
                    <td>
                      <Link to={`/hosts/${item.host_id}`}>{item.hostname}</Link>
                    </td>
                    <td>{kindLabel(item.kind)}</td>
                    <td className="mono">{item.user || "-"}</td>
                    <td className="mono">{item.address || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      )}
    </div>
  );
}

function HealthTab() {
  const health = useQuery({ queryKey: ["system", "health"], queryFn: () => api.get<SystemHealth>("/system/health"), refetchInterval: 5000 });
  const reported = useQuery({ queryKey: ["fleet", "agent-status"], queryFn: getFleetAgentStatus, refetchInterval: 30_000 });
  const states = useMemo(() => new Map(reported.data?.hosts.map((host) => [host.host_id, host])), [reported.data]);
  const data = health.data;
  if (!data) return health.error ? <ErrorNotice error={health.error} /> : <Loading />;
  const rows = data.database.rows;

  return (
    <div className="stack">
      <div className="grid cols-4">
        <Stat label="Rapor işleme (ortanca)" value={ms(data.ingest.p50_ms)} foot={`%95: ${ms(data.ingest.p95_ms)} · en uzun: ${ms(data.ingest.max_ms)}`} />
        <Stat label="Dakikadaki rapor" value={formatNumber(data.ingest.per_minute, 1)} foot={`Açılıştan beri ${formatNumber(data.ingest.count_total)}`} />
        <Stat label="Veritabanı" value={formatBytes(data.database.size_bytes)} foot={`${formatNumber(rows.metric_samples)} ölçüm, ${formatNumber(rows.events)} olay`} />
        <Stat label="Açık panel oturumu" value={formatNumber(data.live_sessions)} foot={`Sunucu ${formatUptime(data.uptime_seconds)} önce başladı`} />
      </div>
      <div className="grid cols-2">
        <Card title="İstekler" note="Sunucu sürecinin başlangıcından beri" flush>
          <table className="table">
            <thead>
              <tr>
                <th>Tür</th>
                <th className="right">İstek</th>
                <th className="right">Hata</th>
              </tr>
            </thead>
            <tbody>
              {data.requests.map((item) => (
                <tr key={item.group}>
                  <td>{GROUP_LABEL[item.group] ?? item.group}</td>
                  <td className="right num">{formatNumber(item.total)}</td>
                  <td className="right num">{formatNumber(item.errors)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Veri ve Saklama">
          <dl className="dl">
            <dt>Sürüm</dt>
            <dd className="mono">{data.version}</dd>
            <dt>Saklama süresi</dt>
            <dd>{data.retention_days} gün</dd>
            <dt>En eski ölçüm</dt>
            <dd className="num">{formatDateTime(data.database.oldest_sample)}</dd>
            <dt>Uyarı kaydı</dt>
            <dd className="num">{formatNumber(rows.alerts)}</dd>
            <dt>Yinelenen olay</dt>
            <dd className="num">{formatNumber(data.duplicate_events)} (yeniden gönderilen raporlardan ayıklandı)</dd>
            <dt>Reddedilen büyük istek</dt>
            <dd className="num">{formatNumber(data.rejected_oversize)}</dd>
            <dt>Geçmiş önbelleği isabeti</dt>
            <dd className="num">{data.cache_hit_ratio === null ? "-" : `%${formatNumber(data.cache_hit_ratio * 100)}`}</dd>
          </dl>
        </Card>
      </div>
      <Card
        title="Ajanlar"
        note={`Son rapordan bu yana geçen süre; ${data.offline_after_seconds} saniyeyi aşan ajan çevrimdışı sayılır. Farklı sürümde ${data.outdated_agents} ajan var.`}
        flush
      >
        {data.agents.length === 0 ? (
          <Empty title="Kayıtlı ajan yok" />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Bilgisayar</th>
                <th>Durum</th>
                <th>Ajan sürümü</th>
                <th>Son rapor</th>
                <th className="right">Gecikme</th>
                <th>Toplayıcılar</th>
                <th className="right">Bekleyen olay</th>
              </tr>
            </thead>
            <tbody>
              {data.agents.map((agent) => {
                const state = states.get(agent.host_id);
                const cell = collectorCell(state);
                return (
                  <tr key={agent.host_id}>
                    <td>
                      <Link to={`/hosts/${agent.host_id}`}>{agent.hostname}</Link>
                    </td>
                    <td>
                      <HostStatus status={agent.status} />
                    </td>
                    <td className="mono">{agent.agent_version || "-"}</td>
                    <td className="num">{formatDateTime(agent.last_seen)}</td>
                    <td className="right num">{formatDuration(agent.lag_seconds)}</td>
                    <td>
                      {state ? (
                        <span className="badge" title={cell.title}>
                          <span className={`dot ${cell.tone}`} />
                          <span className="num">{cell.text}</span>
                        </span>
                      ) : (
                        <span className="muted">{reported.error ? "Alınamadı" : reported.data ? cell.text : "-"}</span>
                      )}
                    </td>
                    <td className="right num">{state ? formatNumber(state.queued_events) : "-"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

export function InsightsPage() {
  const [tab, setTab] = useState<Tab>("rules");
  return (
    <>
      <PageHeader title="Analiz" subtitle="Kuralların ne kadar iş gördüğü, oturum açma denemeleri ve sunucunun kendi ölçümleri" />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "rules" && <RulesTab />}
      {tab === "auth" && <AuthTab />}
      {tab === "health" && <HealthTab />}
    </>
  );
}
