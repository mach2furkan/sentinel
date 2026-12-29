import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseBackup, Send } from "lucide-react";
import { useState, type FormEvent } from "react";
import { splitAddresses } from "../lib/estate";
import { estateApi, type AlertingRules, type NetworkRules, type Upkeep, type UpkeepRules } from "../lib/estateApi";
import { formatBytes, formatDateTime, formatNumber, SEVERITY_LABEL } from "../lib/format";
import { clockToMinute, minuteToClock, zoneText } from "../lib/governance";
import type { Notifications } from "../lib/governanceApi";
import { Card, Empty, ErrorNotice, Loading, StateBadge } from "./ui";

const LOCAL_OFFSET = -new Date().getTimezoneOffset();
const SEVERITIES = ["critical", "high", "medium", "low"] as const;

// Syslog ---------------------------------------------------------------------------------------------

export function SyslogCard({ syslog, isAdmin }: { syslog: Notifications["syslog"]; isAdmin: boolean }) {
  const client = useQueryClient();
  const test = useMutation({ mutationFn: estateApi.testSyslog, onSettled: () => client.invalidateQueries({ queryKey: ["notifications"] }) });
  const last = syslog.deliveries[0];
  return (
    <Card
      title="Syslog / SIEM"
      note="Uyarılar RFC 5424 satırları içinde CEF biçiminde gönderilir; sessiz saatlerden etkilenmez"
      actions={
        <div className="row">
          <StateBadge value={syslog.enabled ? !syslog.last_error : null} on="Çalışıyor" off="Hata" />
          {isAdmin && (
            <button className="btn small" disabled={!syslog.enabled || test.isPending} onClick={() => test.mutate()}>
              <Send size={13} /> Deneme gönder
            </button>
          )}
        </div>
      }
    >
      <div className="stack">
        <ErrorNotice error={test.error} />
        {test.data && (
          <div className={`notice ${test.data.ok ? "success" : "error"}`}>
            {!test.data.ok
              ? `Gönderilemedi: ${test.data.error}`
              : syslog.protocol !== "udp"
                ? "Satır alıcıya iletildi."
                : "Satır ağa verildi. UDP yanıt döndürmez; ulaştığını alıcıda denetleyin."}
          </div>
        )}
        {syslog.enabled ? (
          <dl className="dl">
            <dt>Taşıma</dt>
            <dd>{syslog.protocol === "tls" ? "TLS (şifreli)" : `${syslog.protocol.toUpperCase()} (şifresiz)`}</dd>
            <dt>Gönderilen satır</dt>
            <dd className="num">{formatNumber(syslog.sent)}</dd>
            <dt>Gönderilemeyen</dt>
            <dd className="num">{formatNumber(syslog.failed)}</dd>
            <dt>Son gönderim</dt>
            <dd>{last ? `${formatDateTime(last.ts)} · ${last.ok ? "gönderildi" : last.error}` : "Yok"}</dd>
          </dl>
        ) : (
          <p className="muted">Syslog sunucusu tanımlı değil. Sunucuda SENTINEL_SYSLOG_HOST değişkeni tanımlandığında çalışır.</p>
        )}
      </div>
    </Card>
  );
}

// Quiet hours, escalation and automatic cases ------------------------------------------------------------

function AlertingForm({ saved, quietNow, isAdmin }: { saved: AlertingRules; quietNow: boolean; isAdmin: boolean }) {
  const client = useQueryClient();
  const [form, setForm] = useState(saved);
  const save = useMutation({
    mutationFn: () => estateApi.saveAlerting(form),
    onSuccess: (value) => client.setQueryData(["alerting"], value),
  });
  const clock = (key: "quiet_start" | "quiet_end", label: string) => (
    <label className="field">
      <span className="field-label">{label}</span>
      <input
        className="input"
        type="time"
        required
        disabled={!isAdmin || !form.quiet}
        value={minuteToClock(form[key])}
        onChange={(event) => event.target.value && setForm({ ...form, [key]: clockToMinute(event.target.value), utc_offset: LOCAL_OFFSET })}
      />
    </label>
  );
  return (
    <Card title="Uyarı Sonrası Kurallar" actions={quietNow && <span className="badge">Şu anda sessiz saatler</span>}>
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        {save.isSuccess && <div className="notice success">Kurallar kaydedildi.</div>}
        <div>
          <div className="section-title" style={{ marginTop: 0 }}>
            Sessiz saatler
          </div>
          <div className="gv-inline">
            <label className="row" style={{ height: 34 }}>
              <input type="checkbox" disabled={!isAdmin} checked={form.quiet} onChange={(event) => setForm({ ...form, quiet: event.target.checked })} /> Uygula
            </label>
            {clock("quiet_start", `Başlangıç (${zoneText(form.utc_offset)})`)}
            {clock("quiet_end", "Bitiş")}
          </div>
          <div className="field-hint">Webhook ve e-posta bekletilir, bitişte tek özet gönderilir. Kritik uyarılar hiç bekletilmez.</div>
        </div>
        <div>
          <div className="section-title">Yükseltme</div>
          <div className="gv-inline">
            <label className="field">
              <span className="field-label">Ele alınmama süresi (dakika)</span>
              <input
                className="input"
                type="number"
                min={0}
                max={10080}
                required
                disabled={!isAdmin}
                value={form.escalate_minutes}
                onChange={(event) => setForm({ ...form, escalate_minutes: Number(event.target.value) })}
              />
            </label>
            <label className="field">
              <span className="field-label">En düşük önem</span>
              <select
                className="select"
                disabled={!isAdmin || form.escalate_minutes === 0}
                value={form.escalate_severity}
                onChange={(event) => setForm({ ...form, escalate_severity: event.target.value as AlertingRules["escalate_severity"] })}
              >
                {SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {SEVERITY_LABEL[severity]}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="field-hint">Süre dolduğunda hâlâ incelemeye alınmamış uyarılar bir kez daha bildirilir. 0: kapalı.</div>
        </div>
        <label className="field" style={{ maxWidth: 340 }}>
          <span className="field-label">Kendiliğinden vaka açma</span>
          <select className="select" disabled={!isAdmin} value={form.auto_case} onChange={(event) => setForm({ ...form, auto_case: event.target.value as AlertingRules["auto_case"] })}>
            <option value="off">Kapalı</option>
            <option value="critical">Kritik uyarılarda</option>
            <option value="high">Yüksek ve kritik uyarılarda</option>
          </select>
          <span className="field-hint">Vaka, müdahale kılavuzunun adımlarıyla açılır. Aynı bilgisayarın 24 saat içindeki uyarıları aynı vakada toplanır.</span>
        </label>
        {isAdmin && (
          <div>
            <button className="btn primary" type="submit" disabled={save.isPending}>
              Kaydet
            </button>
          </div>
        )}
      </form>
    </Card>
  );
}

export function AlertingCard({ isAdmin }: { isAdmin: boolean }) {
  const alerting = useQuery({ queryKey: ["alerting"], queryFn: estateApi.alerting });
  if (!alerting.data) return alerting.error ? <ErrorNotice error={alerting.error} /> : <Loading />;
  const { quiet_now: quietNow, ...saved } = alerting.data;
  return <AlertingForm saved={saved} quietNow={quietNow} isAdmin={isAdmin} />;
}

// Daily work ----------------------------------------------------------------------------------------------

function UpkeepForm({ data }: { data: Upkeep }) {
  const client = useQueryClient();
  const [form, setForm] = useState<UpkeepRules>(data.settings);
  const save = useMutation({ mutationFn: () => estateApi.saveUpkeep(form), onSuccess: () => client.invalidateQueries({ queryKey: ["upkeep"] }) });
  const seal = data.last_seal;
  return (
    <form
      className="stack"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}
    >
      <ErrorNotice error={save.error} />
      {save.isSuccess && <div className="notice success">Günlük bakım ayarı kaydedildi.</div>}
      <label className="row">
        <input type="checkbox" disabled={!data.backup_ready && !form.backup} checked={form.backup} onChange={(event) => setForm({ ...form, backup: event.target.checked })} />
        Veritabanını her gün yedekle
      </label>
      {!data.backup_ready && <div className="field-hint">Sunucuda SENTINEL_BACKUP_DIR değişkeni tanımlı olmadığı için yedekleme kapalı.</div>}
      <label className="row">
        <input type="checkbox" disabled={!data.channels && !form.seal} checked={form.seal} onChange={(event) => setForm({ ...form, seal: event.target.checked })} />
        İşlem kaydını her gün mühürle ve mührü bildirim kanallarına gönder
      </label>
      {!data.channels && <div className="field-hint">Mührün gönderileceği bir bildirim kanalı tanımlı değil.</div>}
      <div className="gv-inline">
        <label className="field">
          <span className="field-label">Saat ({zoneText(form.utc_offset)})</span>
          <input
            className="input"
            type="time"
            required
            value={minuteToClock(form.minute)}
            onChange={(event) => event.target.value && setForm({ ...form, minute: clockToMinute(event.target.value), utc_offset: LOCAL_OFFSET })}
          />
        </label>
        <label className="field">
          <span className="field-label">Saklanacak yedek sayısı</span>
          <input className="input" type="number" min={1} max={90} required value={form.keep || ""} onChange={(event) => setForm({ ...form, keep: Number(event.target.value) })} />
        </label>
        <button className="btn primary" type="submit" disabled={save.isPending}>
          Kaydet
        </button>
      </div>
      {seal && (
        <div className="field-hint">
          Son mühür: {formatDateTime(seal.ts)} · {seal.ok ? `kayıt ${seal.last_id} gönderildi` : seal.error}
        </div>
      )}
    </form>
  );
}

export function UpkeepCard() {
  const client = useQueryClient();
  const upkeep = useQuery({ queryKey: ["upkeep"], queryFn: estateApi.upkeep, refetchInterval: 60_000 });
  const run = useMutation({ mutationFn: estateApi.backup, onSettled: () => client.invalidateQueries({ queryKey: ["upkeep"] }) });
  const check = useMutation({ mutationFn: estateApi.checkBackup });
  const data = upkeep.data;
  return (
    <Card
      title="Günlük Bakım"
      note="Otomatik veritabanı yedeği ve işlem kaydı mührü"
      actions={
        <button className="btn small" disabled={!data?.backup_ready || run.isPending} onClick={() => run.mutate()}>
          <DatabaseBackup size={13} /> {run.isPending ? "Yedekleniyor" : "Şimdi yedekle"}
        </button>
      }
    >
      {!data ? (
        upkeep.error ? <ErrorNotice error={upkeep.error} /> : <Loading />
      ) : (
        <div className="stack">
          <ErrorNotice error={run.error ?? check.error} />
          {run.data && (
            <div className={`notice ${run.data.ok ? "success" : "error"}`}>
              {run.data.ok ? `Yedek alındı: ${run.data.name}, ${formatNumber(run.data.rows)} kayıt.` : run.data.error}
            </div>
          )}
          {check.data && (
            <div className={`notice ${check.data.ok ? "success" : "error"}`}>
              {check.data.ok
                ? `${check.variables}: ${check.data.tables} tablo ve ${formatNumber(check.data.rows)} kaydın özetleri doğru.`
                : `${check.variables}: ${check.data.error}`}
            </div>
          )}
          <UpkeepForm key={JSON.stringify(data.settings)} data={data} />
          {data.last_backup && !data.last_backup.ok && <div className="notice error">Son yedek başarısız: {data.last_backup.error}</div>}
          {data.files.length === 0 ? (
            data.backup_ready && <Empty title="Henüz otomatik yedek yok" />
          ) : (
            <div className="table-wrap" style={{ maxHeight: 300, overflowY: "auto" }}>
              <table className="table">
                <thead>
                  <tr>
                    <th>Yedek</th>
                    <th>Zaman</th>
                    <th className="right">Boyut</th>
                    <th aria-label="İşlemler" />
                  </tr>
                </thead>
                <tbody>
                  {data.files.map((file) => (
                    <tr key={file.name}>
                      <td className="mono">{file.name}</td>
                      <td className="num">{formatDateTime(file.created_at)}</td>
                      <td className="right num">{formatBytes(file.bytes)}</td>
                      <td className="right">
                        <button className="btn small" disabled={check.isPending} onClick={() => check.mutate(file.name)}>
                          Denetle
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="field-hint">Yedekler sunucudaki dizinde kalır; parola özetleri içerdikleri için panelden indirilmez. Diskin bozulmasına karşı dizini başka bir yere de kopyalayın.</p>
        </div>
      )}
    </Card>
  );
}

// Network access ----------------------------------------------------------------------------------------------

function NetworkForm({ saved }: { saved: NetworkRules }) {
  const client = useQueryClient();
  const [enabled, setEnabled] = useState(saved.enabled);
  const [text, setText] = useState(saved.allowed.join("\n"));
  const save = useMutation({
    mutationFn: () => estateApi.saveNetwork({ enabled, allowed: splitAddresses(text) }),
    onSuccess: (value) => {
      setText(value.allowed.join("\n"));
      client.setQueryData(["network"], value);
    },
  });
  return (
    <form
      className="stack"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}
    >
      <ErrorNotice error={save.error} />
      {save.isSuccess && <div className="notice success">Erişim kuralı kaydedildi.</div>}
      <label className="row">
        <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> Yalnızca bu adreslerden girişe izin ver
      </label>
      <label className="field">
        <span className="field-label">Adresler ve ağlar</span>
        <textarea className="input mono" rows={4} value={text} placeholder={"192.168.1.0/24\n10.0.0.15"} onChange={(event) => setText(event.target.value)} />
        <span className="field-hint">
          Her satıra bir adres veya ağ. Sizin adresiniz: <span className="mono">{saved.own_address || "bilinmiyor"}</span>
        </span>
      </label>
      <div className="row">
        <button className="btn primary" type="submit" disabled={save.isPending}>
          Kaydet
        </button>
        {saved.own_address && !splitAddresses(text).includes(saved.own_address) && (
          <button className="btn" type="button" onClick={() => setText([...splitAddresses(text), saved.own_address].join("\n"))}>
            Adresimi ekle
          </button>
        )}
      </div>
    </form>
  );
}

export function NetworkCard() {
  const network = useQuery({ queryKey: ["network"], queryFn: estateApi.network });
  return (
    <Card title="Ağ Kısıtlaması" note="Paneli ve API anahtarlarını kapsar; ajanlar her yerden veri göndermeyi sürdürür. Sunucunun kendisi her zaman izinlidir">
      {network.data ? <NetworkForm saved={network.data} /> : network.error ? <ErrorNotice error={network.error} /> : <Loading />}
    </Card>
  );
}
