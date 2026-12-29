import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Download, Send, Trash2, Upload } from "lucide-react";
import { useMemo, useRef, useState, type FormEvent } from "react";
import { useAuth } from "../lib/auth";
import { formatBytes, formatDate, formatDateTime, formatNumber, formatRelative } from "../lib/format";
import { clockToMinute, minuteToClock, zoneText } from "../lib/governance";
import { governanceApi, type DigestSettings, type Retention } from "../lib/governanceApi";
import { qrMatrix, qrPath } from "../lib/qr";
import "../pages/Governance.css";
import { MailCard, saveFile } from "./Assurance";
import { AlertingCard, SyslogCard, UpkeepCard } from "./Stewardship";
import { AnnouncementCard, WeeklyCard, ZoneCard } from "./Team";
import { Card, Empty, ErrorNotice, Loading, StateBadge } from "./ui";

const LOCAL_OFFSET = -new Date().getTimezoneOffset();

// Notifications ----------------------------------------------------------------------

function DigestForm({ saved, isAdmin }: { saved: DigestSettings; isAdmin: boolean }) {
  const client = useQueryClient();
  const [form, setForm] = useState(saved);
  const preview = useQuery({ queryKey: ["notifications", "digest"], queryFn: governanceApi.digestPreview });
  const save = useMutation({
    mutationFn: () => governanceApi.saveDigest(form),
    onSuccess: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });
  return (
    <Card title="Günlük Özet" note="Son 24 saatin özeti her gün aynı saatte tanımlı kanallara gönderilir">
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error ?? preview.error} />
        {save.isSuccess && <div className="notice success">Günlük özet ayarı kaydedildi.</div>}
        <div className="gv-inline">
          <label className="row" style={{ height: 34 }}>
            <input type="checkbox" disabled={!isAdmin} checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Gönder
          </label>
          <label className="field">
            <span className="field-label">Saat ({zoneText(form.utc_offset)})</span>
            <input
              className="input"
              type="time"
              required
              disabled={!isAdmin}
              value={minuteToClock(form.minute)}
              // The clock is the one of whoever sets it, so the zone is stored along with it.
              onChange={(event) => event.target.value && setForm({ ...form, minute: clockToMinute(event.target.value), utc_offset: LOCAL_OFFSET })}
            />
          </label>
          {isAdmin && (
            <button className="btn" type="submit" disabled={save.isPending}>
              Kaydet
            </button>
          )}
        </div>
        <div className="code-block gv-pre">{preview.data?.text ?? "…"}</div>
      </form>
    </Card>
  );
}

const DELIVERY_KIND: Record<string, string> = { alert: "Uyarı", digest: "Günlük özet", test: "Deneme", quiet: "Sessiz saatler", escalation: "Yükseltme", seal: "Mühür", upkeep: "Bakım", weekly: "Haftalık rapor", outage: "Toplu kesinti" };

export function NotificationSettings({ isAdmin }: { isAdmin: boolean }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["notifications"], queryFn: governanceApi.notifications, refetchInterval: 15_000 });
  const test = useMutation({
    mutationFn: governanceApi.testNotification,
    onSettled: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });
  const data = query.data;
  if (!data) return query.error ? <ErrorNotice error={query.error} /> : <Loading />;
  return (
    <div className="stack">
      <Card
        title="Webhook"
        note={data.enabled ? (data.signed ? "İletiler HMAC-SHA256 ile imzalanıyor" : "İletiler imzasız; SENTINEL_WEBHOOK_SECRET tanımlanırsa imzalanır") : undefined}
        actions={
          <div className="row">
            <StateBadge value={data.enabled ? !data.last_error : null} on="Çalışıyor" off="Hata" />
            {isAdmin && (
              <button className="btn small" disabled={!data.enabled || test.isPending} onClick={() => test.mutate()}>
                <Send size={13} /> Deneme gönder
              </button>
            )}
          </div>
        }
        flush={data.deliveries.length > 0}
      >
        <ErrorNotice error={test.error} />
        {test.data && (
          <div className={`notice ${test.data.ok ? "success" : "error"}`} style={{ margin: data.deliveries.length ? 12 : "0 0 12px" }}>
            {test.data.ok ? `Alıcı bildirimi ${test.data.milliseconds} ms içinde kabul etti.` : `Gönderilemedi: ${test.data.error}`}
          </div>
        )}
        {!data.enabled ? (
          <p className="muted">Bildirim adresi tanımlı değil. Sunucuda SENTINEL_WEBHOOK_URL değişkeni tanımlandığında yeni uyarılar ve günlük özet gönderilir.</p>
        ) : data.deliveries.length === 0 ? (
          <Empty title="Son gönderim yok">Sunucu başladığından beri bildirim gönderilmedi.</Empty>
        ) : (
          <div className="table-wrap" style={{ maxHeight: 360, overflowY: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>Zaman</th>
                  <th>Tür</th>
                  <th>İçerik</th>
                  <th>Sonuç</th>
                </tr>
              </thead>
              <tbody>
                {data.deliveries.map((item, index) => (
                  <tr key={`${item.ts} ${index}`}>
                    <td className="num">{formatDateTime(item.ts)}</td>
                    <td>{DELIVERY_KIND[item.kind] ?? item.kind}</td>
                    <td className="wb-wrap">{item.text}</td>
                    <td>
                      <span className="badge">
                        <span className={`dot ${item.ok ? "good" : "critical"}`} />
                        {item.ok ? `${item.milliseconds} ms` : item.error}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <MailCard mail={data.mail} isAdmin={isAdmin} />
      <SyslogCard syslog={data.syslog} isAdmin={isAdmin} />
      <ZoneCard isAdmin={isAdmin} />
      <AlertingCard isAdmin={isAdmin} />
      <DigestForm key={JSON.stringify(data.digest)} saved={data.digest} isAdmin={isAdmin} />
      <WeeklyCard isAdmin={isAdmin} />
      {isAdmin && <AnnouncementCard />}
    </div>
  );
}

// Storage and backup --------------------------------------------------------------------

const TABLE_LABEL: Record<string, string> = {
  metric_samples: "Ölçümler",
  process_samples: "Süreç geçmişi",
  events: "Olay kayıtları",
  alerts: "Uyarılar",
  snapshots: "Son durumlar",
  audit_log: "İşlem kaydı",
  hosts: "Bilgisayarlar",
  users: "Kullanıcılar",
  indicators: "Göstergeler",
  cases: "Vakalar",
  case_tasks: "Vaka görevleri",
  baselines: "Temel durumlar",
  settings: "Ayarlar",
};

function RetentionForm({ saved, isAdmin }: { saved: Retention; isAdmin: boolean }) {
  const client = useQueryClient();
  const [form, setForm] = useState(saved);
  const save = useMutation({
    mutationFn: () => governanceApi.saveRetention(form),
    onSuccess: () => Promise.all([["storage"], ["system"], ["compliance"]].map((queryKey) => client.invalidateQueries({ queryKey }))),
  });
  const shorter = (Object.keys(form) as (keyof Retention)[]).some((key) => form[key] > 0 && (form[key] < saved[key] || saved[key] === 0));
  const field = (key: keyof Retention, label: string, hint: string, min = 1) => (
    <label className="field">
      <span className="field-label">{label}</span>
      <input className="input" type="number" min={min} max={3650} required disabled={!isAdmin} value={form[key]} onChange={(event) => setForm({ ...form, [key]: Number(event.target.value) })} />
      <span className="field-hint">{hint}</span>
    </label>
  );
  return (
    <Card title="Saklama Süreleri" note="Gün olarak; süresi dolan kayıtları saatlik temizlik siler">
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          if (!shorter || window.confirm("Yeni süreden eski kayıtlar bir sonraki temizlikte kalıcı olarak silinecek. Devam edilsin mi?")) save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        {save.isSuccess && <div className="notice success">Saklama süreleri kaydedildi.</div>}
        <div className="grid cols-3">
          {field("metrics_days", "Ölçüm ve süreç geçmişi", "Grafikler ve eğilimler")}
          {field("events_days", "Olay kayıtları", "Uyumluluk için en az 90 gün önerilir")}
          {field("alerts_days", "Kapatılmış uyarılar", "0: süresiz. Vakaya bağlı uyarılar silinmez", 0)}
        </div>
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

function Backup() {
  const client = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [problem, setProblem] = useState<Error | null>(null);
  const save = useMutation({
    mutationFn: governanceApi.backup,
    onSuccess: (document) => saveFile(`sentinel-ayarlar-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(document, null, 2)),
  });
  const load = useMutation({ mutationFn: governanceApi.restore, onSuccess: () => client.invalidateQueries() });
  const read = async (file: File | undefined) => {
    setProblem(null);
    load.reset();
    if (!file) return;
    try {
      const document: unknown = JSON.parse(await file.text());
      if (window.confirm("Aynı adlı kural, profil ve planlar yedektekiyle değiştirilecek, eşikler yedektekine dönecek. Devam edilsin mi?")) load.mutate(document);
    } catch {
      setProblem(new Error("Dosya geçerli bir JSON belgesi değil"));
    }
  };
  const result = load.data;
  return (
    <Card title="Yapılandırma Yedeği" note="Eşikler, özel kurallar, göstergeler, yazılım ilkesi, profiller, bakım planları, müdahale hedefleri ve uyarı sonrası kurallar">
      <div className="stack">
        <ErrorNotice error={problem ?? save.error ?? load.error} />
        {result && (
          <div className="notice success">
            Yedek geri yüklendi: {result.rules} kural, {result.indicators} yeni gösterge, {result.software} yazılım kuralı, {result.profiles} profil, {result.plans} plan.
          </div>
        )}
        <div className="row">
          <button className="btn" disabled={save.isPending} onClick={() => save.mutate()}>
            <Download size={14} /> Yedeği İndir
          </button>
          <button className="btn" disabled={load.isPending} onClick={() => input.current?.click()}>
            <Upload size={14} /> Yedekten Yükle
          </button>
          <input
            ref={input}
            type="file"
            accept="application/json,.json"
            hidden
            onChange={(event) => {
              void read(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </div>
        <p className="field-hint">Yedekte kullanıcı, parola, anahtar veya toplanan veri bulunmaz. Dosya hatalıysa hiçbir ayar değişmez.</p>
      </div>
    </Card>
  );
}

function DatabaseBackup() {
  return (
    <Card title="Veritabanı Yedeği" note="Toplanan veriler, hesaplar ve ayarlar dahil her şey">
      <div className="stack">
        <p>Elle yedek, sunucunun kurulu olduğu bilgisayarda komutla alınır; sunucu çalışırken alınabilir.</p>
        <div className="code-block">python run.py --backup</div>
        <p>Geri yüklemek için önce sunucuyu durdurun. Komut dosyayı denetler, onay ister ve veritabanındaki her şeyi yedektekiyle değiştirir.</p>
        <div className="code-block">python run.py --restore DOSYA</div>
        <p className="field-hint">Dosya parola özetlerini içerir; erişimi kısıtlı bir yerde saklayın. İki adımlı doğrulama, aynı .env dosyasıyla çalışmaya devam eder.</p>
      </div>
    </Card>
  );
}

export function StorageSettings({ isAdmin }: { isAdmin: boolean }) {
  const query = useQuery({ queryKey: ["storage"], queryFn: governanceApi.storage, refetchInterval: 60_000 });
  const data = query.data;
  if (!data) return query.error ? <ErrorNotice error={query.error} /> : <Loading />;
  const largest = Math.max(1, ...data.tables.map((table) => table.bytes));
  return (
    <div className="stack">
      <RetentionForm key={JSON.stringify(data.retention)} saved={data.retention} isAdmin={isAdmin} />
      {isAdmin && <Backup />}
      {isAdmin && <UpkeepCard />}
      {isAdmin && <DatabaseBackup />}
      <Card title="Depolama" note={`Veritabanı ${formatBytes(data.total_bytes)} · son 24 saatte ${formatNumber(Object.values(data.rows_last_day).reduce((a, b) => a + b, 0))} yeni kayıt`} flush>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Tablo</th>
                <th>Boyut</th>
                <th className="right">Kayıt (yaklaşık)</th>
                <th>En eski kayıt</th>
              </tr>
            </thead>
            <tbody>
              {data.tables.slice(0, 8).map((table) => (
                <tr key={table.name}>
                  <td>
                    <div className="cell-title">{TABLE_LABEL[table.name] ?? table.name}</div>
                    {TABLE_LABEL[table.name] && <div className="cell-sub mono">{table.name}</div>}
                  </td>
                  <td>
                    <div className="gv-share">
                      <div className="gv-bar">
                        <i style={{ width: `${(table.bytes * 100) / largest}%`, background: "var(--series-1)" }} />
                      </div>
                      <span className="num">{formatBytes(table.bytes, 0)}</span>
                    </div>
                  </td>
                  <td className="right num">{formatNumber(table.rows)}</td>
                  <td className="num">{formatDate(data.oldest[table.name])}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

// API keys ----------------------------------------------------------------------------------

export function ApiKeys() {
  const client = useQueryClient();
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [copied, setCopied] = useState(false);
  const refresh = () => client.invalidateQueries({ queryKey: ["api-keys"] });
  const keys = useQuery({ queryKey: ["api-keys"], queryFn: governanceApi.keys });
  const create = useMutation({
    mutationFn: () => governanceApi.createKey({ name, days: days ? Number(days) : null }),
    onSuccess: () => {
      setName("");
      setCopied(false);
      return refresh();
    },
  });
  const remove = useMutation({ mutationFn: governanceApi.deleteKey, onSettled: refresh });
  return (
    <div className="grid split">
      <Card title="API Anahtarları" note="Başka sistemlerin veri okuması için; hiçbir şeyi değiştiremez" flush>
        <ErrorNotice error={keys.error ?? remove.error} />
        {keys.isLoading ? (
          <Loading />
        ) : !keys.data?.length ? (
          !keys.error && <Empty title="Anahtar yok" />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Ad</th>
                  <th>Bitiş</th>
                  <th>Son kullanım</th>
                  <th>Oluşturan</th>
                  <th aria-label="İşlemler" />
                </tr>
              </thead>
              <tbody>
                {keys.data.map((key) => (
                  <tr key={key.id}>
                    <td>
                      <div className="cell-title">{key.name}</div>
                      <div className="cell-sub mono">{key.prefix}…</div>
                    </td>
                    <td className="num">{key.expired ? "Süresi doldu" : key.expires_at ? formatDate(key.expires_at) : "Süresiz"}</td>
                    <td>{key.last_used ? formatRelative(key.last_used) : "Kullanılmadı"}</td>
                    <td>{key.created_by}</td>
                    <td className="right">
                      <button
                        className="btn small icon danger"
                        aria-label={`${key.name} anahtarını sil`}
                        disabled={remove.isPending}
                        onClick={() => window.confirm(`${key.name} anahtarı silinsin mi? Onu kullanan sistemler erişimini kaybeder.`) && remove.mutate(key.id)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card title="Yeni Anahtar">
        <form
          className="stack"
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            create.mutate();
          }}
        >
          <ErrorNotice error={create.error} />
          <label className="field">
            <span className="field-label">Ad</span>
            <input className="input" required minLength={3} maxLength={64} value={name} placeholder="Kullanacak sistem" onChange={(event) => setName(event.target.value)} />
          </label>
          <label className="field">
            <span className="field-label">Geçerlilik</span>
            <select className="select" value={days} onChange={(event) => setDays(event.target.value)}>
              <option value="30">30 gün</option>
              <option value="90">90 gün</option>
              <option value="365">1 yıl</option>
              <option value="">Süresiz</option>
            </select>
          </label>
          <button className="btn primary" type="submit" disabled={create.isPending}>
            Anahtar Oluştur
          </button>
          {create.data && (
            <div className="notice success">
              Anahtarı şimdi kopyalayın, bir daha gösterilmez.
              <div className="code-block" style={{ margin: "8px 0" }}>
                {create.data.key}
              </div>
              <button
                className="btn small"
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(create.data.key);
                  setCopied(true);
                }}
              >
                <Copy size={13} /> {copied ? "Kopyalandı" : "Kopyala"}
              </button>
            </div>
          )}
          <p className="field-hint">İsteklerde Authorization: Bearer başlığıyla gönderilir. İzleyici yetkisiyle okuma yapar.</p>
        </form>
      </Card>
    </div>
  );
}

// Own account -----------------------------------------------------------------------------------

export function QrCode({ text }: { text: string }) {
  const grid = useMemo(() => qrMatrix(text), [text]);
  return (
    <svg className="gv-qr" viewBox={`0 0 ${grid.length + 8} ${grid.length + 8}`} shapeRendering="crispEdges" role="img" aria-label="Kurulum karekodu">
      <path d={qrPath(grid)} fill="#000" />
    </svg>
  );
}

export function TwoFactor() {
  const client = useQueryClient();
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const { reload } = useAuth();
  const refresh = () => client.invalidateQueries({ queryKey: ["factor"] });
  const factor = useQuery({ queryKey: ["factor"], queryFn: governanceApi.factor });
  const setup = useMutation({ mutationFn: governanceApi.setupFactor });
  const enable = useMutation({
    mutationFn: () => governanceApi.enableFactor(code),
    onSuccess: () => {
      setCode("");
      setup.reset();
      void reload();
      return refresh();
    },
  });
  const disable = useMutation({
    mutationFn: () => governanceApi.disableFactor(password),
    onSuccess: () => {
      setPassword("");
      enable.reset();
      return refresh();
    },
  });
  const state = factor.data;
  const codes = enable.data?.recovery_codes;
  return (
    <Card title="İki Adımlı Doğrulama" actions={state && <StateBadge value={state.enabled} on="Açık" off="Kapalı" />}>
      <ErrorNotice error={factor.error ?? setup.error ?? enable.error ?? disable.error} />
      <div className="stack">
        {codes && (
          <div className="notice success">
            Doğrulama açıldı. Telefonunuza erişemezseniz bu kodlardan her biri bir kez kullanılabilir; güvenli bir yerde saklayın, yeniden gösterilmez.
            <div className="code-block gv-codes" style={{ marginTop: 8 }}>
              {codes.map((item) => (
                <span key={item}>{item}</span>
              ))}
            </div>
          </div>
        )}
        {state?.enabled ? (
          <>
            <p>
              {formatDate(state.since)} tarihinden beri açık. Kalan kurtarma kodu: <b className="num">{state.recovery_left}</b>
            </p>
            <form
              className="gv-inline"
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                disable.mutate();
              }}
            >
              <label className="field">
                <span className="field-label">Kapatmak için parolanız</span>
                <input className="input" type="password" required autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} />
              </label>
              <button className="btn danger" type="submit" disabled={disable.isPending}>
                Doğrulamayı Kapat
              </button>
            </form>
          </>
        ) : setup.data ? (
          <div className="gv-setup">
            <QrCode text={setup.data.uri} />
            <form
              className="stack"
              style={{ flex: "1 1 240px" }}
              onSubmit={(event: FormEvent) => {
                event.preventDefault();
                enable.mutate();
              }}
            >
              <p>Karekodu telefonunuzdaki doğrulama uygulamasıyla okutun, ardından uygulamanın gösterdiği kodu girin.</p>
              <div className="field">
                <span className="field-label">Karekod okunmuyorsa anahtar</span>
                <div className="code-block">{setup.data.secret.match(/.{1,4}/g)?.join(" ")}</div>
              </div>
              <label className="field">
                <span className="field-label">6 haneli kod</span>
                <input className="input mono" inputMode="numeric" autoComplete="one-time-code" required minLength={6} maxLength={7} autoFocus value={code} onChange={(event) => setCode(event.target.value)} />
              </label>
              <div>
                <button className="btn primary" type="submit" disabled={enable.isPending}>
                  Doğrula ve Aç
                </button>
              </div>
            </form>
          </div>
        ) : (
          state && (
            <>
              <p className="muted">Açıldığında oturum açarken parolanın yanında telefonunuzdaki uygulamanın ürettiği kod da istenir.</p>
              <div>
                <button className="btn primary" disabled={setup.isPending} onClick={() => setup.mutate()}>
                  Kurulumu Başlat
                </button>
              </div>
            </>
          )
        )}
      </div>
    </Card>
  );
}

export function LoginHistory({ labels }: { labels: Record<string, string> }) {
  const history = useQuery({ queryKey: ["login-history"], queryFn: governanceApi.history });
  const data = history.data;
  return (
    <Card title="Hesap Hareketleri" note={data ? `Son 7 günde ${data.failed_7d} hatalı giriş denemesi` : undefined} flush>
      <ErrorNotice error={history.error} />
      {!data ? (
        !history.error && <Loading />
      ) : data.items.length === 0 ? (
        <Empty title="Kayıt yok" />
      ) : (
        <div className="table-wrap" style={{ maxHeight: 460, overflowY: "auto" }}>
          <table className="table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>İşlem</th>
                <th>Adres</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr key={item.id}>
                  <td className="num">{formatDateTime(item.ts)}</td>
                  <td>
                    <span className="row">
                      <span className={`dot ${item.action === "auth.login_failed" ? "critical" : "good"}`} />
                      {labels[item.action] ?? item.action}
                    </span>
                  </td>
                  <td className="mono">{item.address || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
