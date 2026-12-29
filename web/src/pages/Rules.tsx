import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { useState } from "react";
import { MaintenanceCard } from "../components/HostMaintenance";
import { Card, Empty, ErrorNotice, Loading, MitreList, PageHeader, Segmented, SeverityBadge } from "../components/ui";
import { api, type Mute, type RuleInfo } from "../lib/api";
import { useAuth } from "../lib/auth";
import { categoryLabel, formatDateTime } from "../lib/format";

const SETTING_LABEL: Record<string, string> = {
  cpu_percent: "İşlemci eşiği (%)",
  memory_percent: "Bellek eşiği (%)",
  disk_percent: "Disk eşiği (%)",
  temperature_c: "Sıcaklık eşiği (°C)",
  sustained_samples: "Ardışık ölçüm",
  zscore: "z skoru eşiği",
  baseline_min_samples: "En az taban ölçümü",
  connection_count: "Bağlantı sayısı",
  definitions_age_days: "İmza yaşı (gün)",
  update_age_days: "Güncelleme yaşı (gün)",
  failed_logins: "Kısa pencere eşiği",
  failed_login_window_minutes: "Kısa pencere (dk)",
  failed_logins_slow: "Uzun pencere eşiği",
  failed_login_slow_window_minutes: "Uzun pencere (dk)",
  distributed_login_hosts: "Bilgisayar sayısı",
  distributed_login_attempts: "Toplam deneme",
  success_after_failures: "Başarısız deneme",
  session_learning_hours: "Öğrenme süresi (saat)",
  session_spread_hosts: "Bilgisayar sayısı",
  trend_horizon_minutes: "Öngörü süresi (dk)",
  trend_min_r2: "En az uyum (R kare)",
  disk_forecast_hours: "Öngörü süresi (saat)",
  clock_skew_seconds: "Saat farkı (sn)",
  suspicious_ports: "İzlenen port",
  risky_listening_ports: "İzlenen port",
  suspicious_processes: "İzlenen ad",
  gpu_temperature_c: "Ekran kartı sıcaklığı (°C)",
  swap_percent: "Takas alanı eşiği (%)",
  battery_percent: "Pil eşiği (%)",
  uptime_days: "Çalışma süresi (gün)",
  scan_hosts: "Bilgisayar sayısı",
  sweep_ports: "Port sayısı",
  integrity_burst: "Dosya sayısı",
  sensitive_commands: "İzlenen ifade",
  chain_tactics: "Aşama sayısı",
  outbreak_hosts: "Bilgisayar sayısı",
  mining_ports: "İzlenen port",
  blocked_addresses: "Engelli adres",
  remote_access_tools: "İzlenen ad",
};

type Filter = "all" | "active" | "state" | "event";

function settingText(value: RuleInfo["settings"][string]): string {
  if (Array.isArray(value)) return `${value.length} kayıt`;
  return value === null ? "-" : String(value);
}

function Mutes() {
  const { isAdmin } = useAuth();
  const queryClient = useQueryClient();
  const mutes = useQuery({ queryKey: ["mutes"], queryFn: () => api.get<Mute[]>("/mutes"), refetchInterval: 60_000 });
  const remove = useMutation({
    mutationFn: (id: number) => api.delete(`/mutes/${id}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["mutes"] }),
  });

  return (
    <Card
      title="Susturulan Kurallar"
      note="Susturma süresi dolana kadar eşleşen bulgular uyarıya dönüştürülmez. Susturma, uyarı ayrıntısından başlatılır."
      flush
    >
      <ErrorNotice error={mutes.error ?? remove.error} />
      {!mutes.data?.length ? (
        <Empty title="Susturulan kural yok" />
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Kural</th>
              <th>Bilgisayar</th>
              <th>Bitiş</th>
              <th>Gerekçe</th>
              <th>Oluşturan</th>
              {isAdmin && <th />}
            </tr>
          </thead>
          <tbody>
            {mutes.data.map((mute) => (
              <tr key={mute.id}>
                <td className="mono">{mute.rule_prefix}</td>
                <td>{mute.host_id ? (mute.hostname ?? mute.host_id) : "Tüm bilgisayarlar"}</td>
                <td className="num">{formatDateTime(mute.until)}</td>
                <td>{mute.reason || "-"}</td>
                <td>{mute.created_by}</td>
                {isAdmin && (
                  <td className="right">
                    <button
                      className="btn small"
                      disabled={remove.isPending}
                      onClick={() => remove.mutate(mute.id)}
                      aria-label="Susturmayı kaldır"
                    >
                      <Trash2 size={13} /> Kaldır
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

export function RulesPage() {
  const [filter, setFilter] = useState<Filter>("all");
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api.get<RuleInfo[]>("/rules"), refetchInterval: 30_000 });

  const visible = (rules.data ?? []).filter((rule) =>
    filter === "all" ? true : filter === "active" ? rule.active_alerts > 0 : rule.kind === filter,
  );

  return (
    <>
      <PageHeader
        title="Tespit Kuralları"
        subtitle="Sunucunun ajan verisine uyguladığı kurallar, geçerli ayarları ve ilişkili MITRE ATT&CK teknikleri"
        actions={
          <Segmented
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "Tümü" },
              { value: "active", label: "Etkin uyarısı olanlar" },
              { value: "state", label: "Durum kuralları" },
              { value: "event", label: "Olay kuralları" },
            ]}
          />
        }
      />
      <ErrorNotice error={rules.error} />
      <div className="stack">
        <Card title={`Kural Kataloğu (${visible.length})`} flush>
          {rules.isLoading ? (
            <Loading />
          ) : visible.length === 0 ? (
            <Empty title="Bu ölçüte uyan kural yok" />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Kural</th>
                    <th>Kategori</th>
                    <th>Önem</th>
                    <th>Kapanma</th>
                    <th>Geçerli Ayarlar</th>
                    <th>MITRE ATT&amp;CK</th>
                    <th className="right">Etkin</th>
                    <th className="right">Son 30 Gün</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((rule) => (
                    <tr key={rule.key}>
                      <td style={{ maxWidth: 380 }}>
                        <div className="cell-title">{rule.title}</div>
                        <div className="cell-sub">{rule.description}</div>
                        <div className="cell-sub mono">{rule.key}</div>
                      </td>
                      <td>{categoryLabel(rule.category)}</td>
                      <td>
                        <SeverityBadge severity={rule.severity} />
                      </td>
                      <td>{rule.kind === "state" ? "Kendiliğinden" : "Yönetici kapatır"}</td>
                      <td>
                        {Object.entries(rule.settings).length === 0 ? (
                          <span className="muted">Ayar yok</span>
                        ) : (
                          Object.entries(rule.settings).map(([key, value]) => (
                            <div key={key} className="cell-sub">
                              {SETTING_LABEL[key] ?? key}: <span className="num">{settingText(value)}</span>
                            </div>
                          ))
                        )}
                      </td>
                      <td>
                        <MitreList items={rule.mitre} />
                      </td>
                      <td className="right num">{rule.active_alerts}</td>
                      <td className="right num">{rule.alerts_30d}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Mutes />
        <MaintenanceCard />
      </div>
    </>
  );
}
