import { ThresholdSuggestions } from "../components/Estate";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Download, ExternalLink, Eye, EyeOff, KeyRound, LogOut, ShieldOff, Trash2, UserX } from "lucide-react";
import { Fragment, useEffect, useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import { AccessAndPrivacy, AuditSeal, OwnData } from "../components/Assurance";
import { ApiKeys, LoginHistory, NotificationSettings, StorageSettings, TwoFactor } from "../components/SettingsExtras";
import { AppearanceCard, BlockedAgentsCard, EnrollmentKeysCard, SessionsCard } from "../components/Team";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Pagination, StateBadge } from "../components/ui";
import {
  api,
  changePassword,
  query,
  type AuditEntry,
  type AuditVerification,
  type Page,
  type SystemInfo,
  type Thresholds,
  type User,
} from "../lib/api";
import { passwordHint } from "../lib/assurance";
import { assuranceApi, useAccessPolicy } from "../lib/assuranceApi";
import { useAuth } from "../lib/auth";
import { auditVerdict, formatDateTime, formatNumber } from "../lib/format";
import { governanceApi } from "../lib/governanceApi";
import { revokeSessions, updateUser } from "../lib/respondApi";
import { NUMERIC_FIELDS } from "./thresholdFields";
import "./Respond.css";

type Tab = "agents" | "thresholds" | "integrations" | "notifications" | "storage" | "keys" | "users" | "audit" | "privacy" | "account";

function AgentSetup() {
  const [visible, setVisible] = useState(false);
  const [copied, setCopied] = useState("");
  const enrollment = useQuery({
    queryKey: ["enrollment"],
    queryFn: () => api.get<{ enrollment_key: string }>("/settings/enrollment"),
  });
  const key = enrollment.data?.enrollment_key ?? "";
  const shown = visible ? key : "*".repeat(Math.min(32, key.length));
  const server = location.origin;

  const copy = async (label: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(label);
    window.setTimeout(() => setCopied(""), 2000);
  };

  const windows = `cd agent\npowershell -ExecutionPolicy Bypass -File install-windows.ps1 -Server "${server}" -EnrollmentKey "${key}"`;
  const unix = `cd agent\npip install -r requirements.txt\npython -m sentinel_agent --server ${server} --enrollment-key ${key}`;
  const mask = (text: string) => (visible ? text : text.replaceAll(key, shown));

  return (
    <div className="stack">
      <ErrorNotice error={enrollment.error} />
      <Card title="Kayıt Anahtarı" note="Ajanların sunucuya ilk kez kaydolurken kullandığı ortak anahtar">
        <div className="row">
          <div className="code-block" style={{ flex: 1 }}>
            {shown || "-"}
          </div>
          <button className="btn icon" onClick={() => setVisible(!visible)} aria-label="Anahtarı göster veya gizle">
            {visible ? <EyeOff size={15} /> : <Eye size={15} />}
          </button>
          <button className="btn" onClick={() => copy("key", key)}>
            <Copy size={14} /> {copied === "key" ? "Kopyalandı" : "Kopyala"}
          </button>
        </div>
        <p className="field-hint" style={{ marginTop: 10 }}>
          Kayıt sonrası her bilgisayara ayrı bir erişim anahtarı verilir ve sunucuda yalnızca özeti saklanır. Kayıt
          anahtarı sunucu yapılandırmasındaki SENTINEL_ENROLLMENT_KEY değişkeniyle değiştirilir.
        </p>
      </Card>

      <EnrollmentKeysCard />
      <BlockedAgentsCard />

      <div className="grid cols-2">
        <Card
          title="Windows Kurulumu"
          note="Yönetici yetkisiyle açılmış PowerShell penceresinde"
          actions={
            <button className="btn small" onClick={() => copy("win", windows)}>
              <Copy size={13} /> {copied === "win" ? "Kopyalandı" : "Kopyala"}
            </button>
          }
        >
          <div className="code-block">{mask(windows)}</div>
          <p className="field-hint" style={{ marginTop: 10 }}>
            Betik gerekli Python paketlerini yükler ve ajanı sistem açılışında çalışan bir zamanlanmış görev olarak
            kaydeder.
          </p>
        </Card>
        <Card
          title="Linux ve macOS Kurulumu"
          note="Python 3.11 veya üzeri gerekir"
          actions={
            <button className="btn small" onClick={() => copy("unix", unix)}>
              <Copy size={13} /> {copied === "unix" ? "Kopyalandı" : "Kopyala"}
            </button>
          }
        >
          <div className="code-block">{mask(unix)}</div>
          <p className="field-hint" style={{ marginTop: 10 }}>
            İzlenecek dosyalar ve toplama aralıkları agent.toml dosyasından ayarlanır. Bilgisayar panelde görünmüyorsa aynı
            komutu sonuna --doctor ekleyerek çalıştırın; sunucuya giden yolu adım adım denetler.
          </p>
        </Card>
      </div>
    </div>
  );
}

const LIST_FIELDS: { key: string; label: string; hint: string }[] = [
  { key: "suspicious_ports", label: "Şüpheli uzak portlar", hint: "Bu portlara giden dış bağlantılar uyarı üretir" },
  { key: "risky_listening_ports", label: "Riskli dinleme portları", hint: "Dış erişime açık dinlenirse uyarı üretir" },
  { key: "mining_ports", label: "Madencilik havuzu portları", hint: "İşlemci yoğunken bu portlara giden bağlantılar uyarı üretir" },
  { key: "blocked_addresses", label: "Engelli adresler", hint: "IP adresi veya ağ aralığı (örneğin 203.0.113.0/24); bağlantı kurulursa kritik uyarı üretilir" },
  { key: "remote_access_tools", label: "Uzaktan erişim araçları", hint: "Süreç adında geçen ifadeler" },
  { key: "suspicious_processes", label: "Şüpheli süreç adları", hint: "Süreç adında geçen ifadeler" },
  { key: "sensitive_commands", label: "Hassas komutlar", hint: "Yönetici yetkisiyle çalıştırılan komutta geçen ifadeler" },
];

// Lists whose entries are text; the others hold port numbers.
const TEXT_LISTS = new Set(["suspicious_processes", "sensitive_commands", "blocked_addresses", "remote_access_tools"]);

function ThresholdsForm({ readOnly }: { readOnly: boolean }) {
  const queryClient = useQueryClient();
  const thresholds = useQuery({
    queryKey: ["thresholds"],
    queryFn: () => api.get<Thresholds>("/settings/thresholds"),
  });
  const [form, setForm] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!thresholds.data) return;
    setForm(
      Object.fromEntries(
        Object.entries(thresholds.data).map(([key, value]) => [key, Array.isArray(value) ? value.join(", ") : String(value)]),
      ),
    );
  }, [thresholds.data]);

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, unknown> = {};
      for (const field of NUMERIC_FIELDS) body[field.key] = Number(form[field.key]);
      for (const field of LIST_FIELDS) {
        const items = (form[field.key] ?? "").split(",").map((item) => item.trim()).filter(Boolean);
        body[field.key] = TEXT_LISTS.has(field.key) ? items : items.map(Number).filter(Number.isFinite);
      }
      return api.put<Thresholds>("/settings/thresholds", body);
    },
    onSuccess: (data) => queryClient.setQueryData(["thresholds"], data),
  });

  if (thresholds.isLoading) return <Loading />;
  const set = (key: string) => (event: { target: { value: string } }) => setForm({ ...form, [key]: event.target.value });

  return (
    <form
      className="stack"
      onSubmit={(event: FormEvent) => {
        event.preventDefault();
        save.mutate();
      }}
    >
      <ErrorNotice error={thresholds.error ?? save.error} />
      {save.isSuccess && <div className="notice success">Eşik değerleri kaydedildi. Yeni değerler sonraki ölçümden itibaren geçerlidir.</div>}
      <ThresholdSuggestions onApply={readOnly ? undefined : (key, value) => setForm((current) => ({ ...current, [key]: String(value) }))} />
      <Card title="Performans ve Anomali Eşikleri">
        <div className="grid cols-3">
          {NUMERIC_FIELDS.map((field) => (
            <label className="field" key={field.key}>
              <span className="field-label">{field.label}</span>
              <input
                className="input"
                type="number"
                step="any"
                min="0"
                required
                disabled={readOnly}
                value={form[field.key] ?? ""}
                onChange={set(field.key)}
              />
              <span className="field-hint">{field.hint}</span>
            </label>
          ))}
        </div>
      </Card>
      <Card title="İzleme Listeleri" note="Değerleri virgülle ayırarak girin">
        <div className="stack">
          {LIST_FIELDS.map((field) => (
            <label className="field" key={field.key}>
              <span className="field-label">{field.label}</span>
              <textarea className="input mono" rows={2} disabled={readOnly} value={form[field.key] ?? ""} onChange={set(field.key)} />
              <span className="field-hint">{field.hint}</span>
            </label>
          ))}
        </div>
      </Card>
      {!readOnly && (
        <div>
          <button className="btn primary" type="submit" disabled={save.isPending}>
            Değişiklikleri Kaydet
          </button>
        </div>
      )}
    </form>
  );
}

function Integrations() {
  const system = useQuery({
    queryKey: ["system"],
    queryFn: () => api.get<SystemInfo>("/system"),
    refetchInterval: 10_000,
  });
  if (system.isLoading) return <Loading />;
  const info = system.data;
  if (!info) return <ErrorNotice error={system.error} />;
  const es = info.elasticsearch;

  return (
    <div className="grid cols-2">
      <Card
        title="Elasticsearch Log Aktarımı"
        actions={<StateBadge value={es.enabled ? !es.last_error : null} on="Çalışıyor" off="Hata" />}
      >
        {es.enabled ? (
          <dl className="dl">
            <dt>Aktarılan kayıt</dt>
            <dd className="num">{formatNumber(es.shipped)}</dd>
            <dt>Kuyrukta bekleyen</dt>
            <dd className="num">{formatNumber(es.queued)}</dd>
            <dt>Son hata</dt>
            <dd>{es.last_error ?? "Yok"}</dd>
          </dl>
        ) : (
          <p className="muted">
            Log aktarımı yapılandırılmamış. Etkinleştirmek için sunucuda SENTINEL_ELASTICSEARCH_URL değişkenini
            tanımlayın.
          </p>
        )}
      </Card>
      <Card title="Analiz ve Görselleştirme Araçları">
        <div className="stack" style={{ gap: 12 }}>
          {[
            { name: "Kibana", url: info.kibana_url, text: "Olay kayıtlarında tam metin arama ve keşif" },
            { name: "Grafana", url: info.grafana_url, text: "Ölçüm panoları ve uzun dönem eğilim analizi" },
          ].map((tool) => (
            <div className="row-between" key={tool.name}>
              <div>
                <div className="cell-title">{tool.name}</div>
                <div className="cell-sub">{tool.text}</div>
              </div>
              {tool.url ? (
                <a className="btn small" href={tool.url} target="_blank" rel="noreferrer">
                  <ExternalLink size={13} /> Aç
                </a>
              ) : (
                <span className="badge">Tanımlı değil</span>
              )}
            </div>
          ))}
        </div>
      </Card>
      <Card
        title="Webhook Bildirimleri"
        actions={<StateBadge value={info.webhook.enabled ? !info.webhook.last_error : null} on="Çalışıyor" off="Hata" />}
      >
        {info.webhook.enabled ? (
          <dl className="dl">
            <dt>Gönderilen bildirim</dt>
            <dd className="num">{formatNumber(info.webhook.sent)}</dd>
            <dt>Gönderilemeyen</dt>
            <dd className="num">{formatNumber(info.webhook.failed)}</dd>
            <dt>Son hata</dt>
            <dd>{info.webhook.last_error ?? "Yok"}</dd>
          </dl>
        ) : (
          <p className="muted">
            Bildirim adresi tanımlı değil. Yeni uyarıların bir adrese gönderilmesi için sunucuda SENTINEL_WEBHOOK_URL
            değişkenini tanımlayın.
          </p>
        )}
      </Card>
      <Card title="Sunucu Yapılandırması">
        <dl className="dl">
          <dt>Sunucu sürümü</dt>
          <dd className="mono">{info.version}</dd>
          <dt>Veri saklama süresi</dt>
          <dd>{info.retention_days} gün</dd>
          <dt>Çevrimdışı eşiği</dt>
          <dd>{info.offline_after_seconds} saniye</dd>
          <dt>Prometheus ölçümleri</dt>
          <dd>{info.metrics_enabled ? "/api/metrics adresinde etkin" : "Kapalı (SENTINEL_METRICS_TOKEN tanımlı değil)"}</dd>
        </dl>
      </Card>
    </div>
  );
}

function Users() {
  const queryClient = useQueryClient();
  const { user: me } = useAuth();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<User[]>("/users") });
  const [form, setForm] = useState({ username: "", full_name: "", password: "", role: "viewer" });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["users"] });

  const create = useMutation({
    mutationFn: () => api.post<User>("/users", form),
    onSuccess: () => {
      setForm({ username: "", full_name: "", password: "", role: "viewer" });
      refresh();
    },
  });
  const remove = useMutation({ mutationFn: (id: number) => api.delete(`/users/${id}`), onSuccess: refresh });
  const [resetting, setResetting] = useState<number | null>(null);
  const [password, setPassword] = useState("");
  const [done, setDone] = useState("");
  const role = useMutation({
    mutationFn: ({ user, next }: { user: User; next: string }) => updateUser(user.id, { role: next }),
    onSuccess: (user) => setDone(`${user.username} hesabının yetkisi güncellendi.`),
    onSettled: refresh,
  });
  const reset = useMutation({
    mutationFn: (user: User) => updateUser(user.id, { password }),
    onSuccess: (user) => {
      setDone(`${user.username} hesabının parolası sıfırlandı ve açık oturumları sonlandırıldı.`);
      setResetting(null);
      setPassword("");
    },
  });
  const revoke = useMutation({
    mutationFn: (user: User) => revokeSessions(user.id),
    onSuccess: (_, user) => setDone(`${user.username} hesabının oturumları sonlandırıldı.`),
  });
  const factor = useMutation({
    mutationFn: (user: User) => governanceApi.resetFactor(user.id),
    onSuccess: (_, user) => setDone(`${user.username} hesabının iki adımlı doğrulaması kapatıldı.`),
    onSettled: refresh,
  });
  const data = useMutation({ mutationFn: (user: User) => assuranceApi.userData(user.id, user.username) });
  const anonymize = useMutation({
    mutationFn: (user: User) => assuranceApi.anonymize(user.id),
    onSuccess: (result, user) => setDone(`${user.username} hesabı silindi. Adı ${result.changed} kayıtta ${result.replacement} olarak değiştirildi.`),
    onSettled: refresh,
  });
  const access = useAccessPolicy();
  const act = (work: () => void) => {
    setDone("");
    for (const mutation of [remove, role, reset, revoke, factor, data, anonymize]) mutation.reset();
    work();
  };
  const set = (key: keyof typeof form) => (event: { target: { value: string } }) =>
    setForm({ ...form, [key]: event.target.value });

  return (
    <div className="stack">
      <Card title="Kullanıcı Hesapları" flush>
        <ErrorNotice error={users.error ?? remove.error ?? role.error ?? reset.error ?? revoke.error ?? factor.error ?? data.error ?? anonymize.error} />
        {done && <div className="notice success">{done}</div>}
        <table className="table">
          <thead>
            <tr>
              <th>Kullanıcı</th>
              <th>Yetki</th>
              <th>Son Giriş</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {users.data?.map((user) => (
              <Fragment key={user.id}>
              <tr>
                <td>
                  <div className="cell-title">{user.full_name || user.username}</div>
                  <div className="cell-sub mono">
                    {user.username}
                    {user.two_factor && " · iki adımlı"}
                  </div>
                </td>
                <td>
                  {user.id === me?.id ? (
                    user.role === "admin" ? "Yönetici" : "İzleyici"
                  ) : (
                    <select
                      className="select"
                      value={user.role}
                      disabled={role.isPending}
                      aria-label={`${user.username} hesabının yetkisi`}
                      onChange={(event) => {
                        const next = event.target.value;
                        const label = next === "admin" ? "yönetici" : "izleyici";
                        if (window.confirm(`${user.username} hesabı ${label} yapılsın mı?`)) act(() => role.mutate({ user, next }));
                      }}
                    >
                      <option value="viewer">İzleyici</option>
                      <option value="admin">Yönetici</option>
                    </select>
                  )}
                </td>
                <td className="num">{formatDateTime(user.last_login)}</td>
                <td className="right">
                  {user.id !== me?.id && (
                    <div className="user-actions">
                      <button
                        className="btn small"
                        aria-expanded={resetting === user.id}
                        onClick={() =>
                          act(() => {
                            setPassword("");
                            setResetting(resetting === user.id ? null : user.id);
                          })
                        }
                      >
                        <KeyRound size={14} /> Parolayı sıfırla
                      </button>
                      <button
                        className="btn small"
                        disabled={revoke.isPending}
                        onClick={() =>
                          window.confirm(`${user.username} hesabının tüm açık oturumları sonlandırılsın mı?`) &&
                          act(() => revoke.mutate(user))
                        }
                      >
                        <LogOut size={14} /> Oturumlarını sonlandır
                      </button>
                      {user.two_factor && (
                        <button
                          className="btn small"
                          disabled={factor.isPending}
                          onClick={() =>
                            window.confirm(`${user.username} hesabının iki adımlı doğrulaması kapatılsın mı?`) &&
                            act(() => factor.mutate(user))
                          }
                        >
                          <ShieldOff size={14} /> Doğrulamayı kapat
                        </button>
                      )}
                      <button className="btn small" disabled={data.isPending} onClick={() => act(() => data.mutate(user))}>
                        <Download size={14} /> Verileri
                      </button>
                      <button
                        className="btn small"
                        disabled={anonymize.isPending}
                        onClick={() =>
                          window.confirm(
                            `${user.username} hesabı silinsin ve adı uyarı, not ve vakalardan çıkarılsın mı? Bu işlem geri alınamaz. İşlem kaydındaki ad kalır.`,
                          ) && act(() => anonymize.mutate(user))
                        }
                      >
                        <UserX size={14} /> Anonimleştir
                      </button>
                      <button
                        className="btn small icon danger"
                        aria-label={`${user.username} hesabını sil`}
                        onClick={() => window.confirm(`${user.username} hesabı silinsin mi?`) && act(() => remove.mutate(user.id))}
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  )}
                </td>
              </tr>
              {resetting === user.id && (
                <tr>
                  <td colSpan={4}>
                    <form
                      className="row"
                      onSubmit={(event: FormEvent) => {
                        event.preventDefault();
                        act(() => reset.mutate(user));
                      }}
                    >
                      <input
                        className="input"
                        type="password"
                        value={password}
                        onChange={(event) => setPassword(event.target.value)}
                        required
                        minLength={access?.min_length ?? 8}
                        maxLength={128}
                        autoFocus
                        autoComplete="new-password"
                        placeholder={`Yeni parola (en az ${access?.min_length ?? 8} karakter)`}
                        aria-label={`${user.username} için yeni parola`}
                      />
                      <button className="btn primary small" type="submit" disabled={reset.isPending}>
                        Kaydet
                      </button>
                      <button className="btn small" type="button" onClick={() => setResetting(null)}>
                        Vazgeç
                      </button>
                      <span className="field-hint">Hesabın açık oturumları sonlandırılır.</span>
                    </form>
                  </td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title="Yeni Kullanıcı">
        <form
          className="stack"
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            create.mutate();
          }}
        >
          <ErrorNotice error={create.error} />
          <label className="field">
            <span className="field-label">Ad soyad</span>
            <input className="input" value={form.full_name} onChange={set("full_name")} />
          </label>
          <label className="field">
            <span className="field-label">Kullanıcı adı</span>
            <input className="input" value={form.username} onChange={set("username")} required minLength={3} pattern="[A-Za-z0-9_.\-]+" />
          </label>
          <label className="field">
            <span className="field-label">Parola</span>
            <input className="input" type="password" value={form.password} onChange={set("password")} required minLength={access?.min_length ?? 8} autoComplete="new-password" />
            <span className="field-hint">{passwordHint(access)}</span>
          </label>
          <label className="field">
            <span className="field-label">Yetki</span>
            <select className="select" value={form.role} onChange={set("role")}>
              <option value="viewer">İzleyici (yalnızca görüntüleme)</option>
              <option value="admin">Yönetici</option>
            </select>
          </label>
          <button className="btn primary" type="submit" disabled={create.isPending}>
            Kullanıcı Oluştur
          </button>
        </form>
      </Card>
    </div>
  );
}

function Account() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const change = useMutation({
    mutationFn: () => changePassword(current, next),
    onSuccess: () => {
      setCurrent("");
      setNext("");
      setRepeat("");
    },
  });
  const access = useAccessPolicy();
  const { user } = useAuth();
  const mismatch = repeat.length > 0 && next !== repeat;

  return (
    <div className="grid cols-2" style={{ alignItems: "start" }}>
      <div className="stack">
      <TwoFactor />
      <Card title="Parola Değiştir">
        <form
          className="stack"
          onSubmit={(event: FormEvent) => {
            event.preventDefault();
            if (!mismatch) change.mutate();
          }}
        >
          <ErrorNotice error={change.error} />
          {change.isSuccess && <div className="notice success">Parolanız güncellendi. Diğer oturumlarınız sonlandırıldı.</div>}
          <label className="field">
            <span className="field-label">Mevcut parola</span>
            <input className="input" type="password" value={current} onChange={(e) => setCurrent(e.target.value)} required autoComplete="current-password" />
          </label>
          <label className="field">
            <span className="field-label">Yeni parola</span>
            <input className="input" type="password" value={next} onChange={(e) => setNext(e.target.value)} required minLength={access?.min_length ?? 8} autoComplete="new-password" />
            <span className="field-hint">{passwordHint(access)}</span>
          </label>
          <label className="field">
            <span className="field-label">Yeni parola (tekrar)</span>
            <input className="input" type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} required autoComplete="new-password" />
            {mismatch && <span className="field-hint" style={{ color: "var(--danger-text)" }}>Parolalar eşleşmiyor</span>}
          </label>
          <button className="btn primary" type="submit" disabled={change.isPending || mismatch}>
            Parolayı Güncelle
          </button>
        </form>
      </Card>
      <AppearanceCard />
      {user && <OwnData username={user.username} />}
      </div>
      <div className="stack">
        <SessionsCard />
        <LoginHistory labels={ACTION_LABEL} />
      </div>
    </div>
  );
}

const AUDIT_LIMIT = 25;
const ACTION_LABEL: Record<string, string> = {
  "auth.login": "Oturum açıldı",
  "auth.login_failed": "Hatalı oturum açma denemesi",
  "auth.password_change": "Parola değiştirildi",
  "alert.acknowledged": "Uyarı incelemeye alındı",
  "alert.resolved": "Uyarı kapatıldı",
  "alert.note": "Uyarıya not eklendi",
  "alert.assign": "Uyarı ataması değiştirildi",
  "alert.bulk_acknowledge": "Uyarılar toplu olarak incelemeye alındı",
  "alert.bulk_resolve": "Uyarılar toplu olarak kapatıldı",
  "alert.bulk_assign": "Uyarılar toplu olarak atandı",
  "settings.thresholds": "Tespit eşikleri değiştirildi",
  "user.create": "Kullanıcı oluşturuldu",
  "user.delete": "Kullanıcı silindi",
  "user.update": "Kullanıcı güncellendi",
  "user.sessions_revoked": "Kullanıcının oturumları sonlandırıldı",
  "host.update": "Bilgisayar kaydı düzenlendi",
  "host.delete": "Bilgisayar kaydı silindi",
  "mute.create": "Kural susturuldu",
  "mute.delete": "Susturma kaldırıldı",
  "maintenance.start": "Bakım modu başlatıldı",
  "maintenance.end": "Bakım modu bitirildi",
  "baseline.save": "Temel durum kaydedildi",
  "baseline.delete": "Temel durum silindi",
  "host.tags": "Bilgisayar etiketleri değiştirildi",
  "case.create": "Vaka açıldı",
  "case.update": "Vaka güncellendi",
  "case.alert_add": "Vakaya uyarı eklendi",
  "case.alert_remove": "Vakadan uyarı çıkarıldı",
  "case.note": "Vakaya not eklendi",
  "case.task_add": "Vakaya görev eklendi",
  "case.task_playbook": "Vakaya kılavuz görevleri eklendi",
  "case.task_done": "Vaka görevi tamamlandı",
  "case.task_reopen": "Vaka görevi yeniden açıldı",
  "case.task_remove": "Vaka görevi silindi",
  "auth.2fa_enable": "İki adımlı doğrulama açıldı",
  "auth.2fa_disable": "İki adımlı doğrulama kapatıldı",
  "user.2fa_reset": "Kullanıcının iki adımlı doğrulaması kapatıldı",
  "apikey.create": "API anahtarı oluşturuldu",
  "apikey.delete": "API anahtarı silindi",
  "rule.create": "Özel kural oluşturuldu",
  "rule.update": "Özel kural güncellendi",
  "rule.delete": "Özel kural silindi",
  "indicator.create": "Gösterge eklendi",
  "indicator.import": "Göstergeler toplu olarak eklendi",
  "indicator.delete": "Gösterge silindi",
  "profile.save": "Eşik profili kaydedildi",
  "profile.delete": "Eşik profili silindi",
  "plan.create": "Bakım planı oluşturuldu",
  "plan.update": "Bakım planı güncellendi",
  "plan.delete": "Bakım planı silindi",
  "settings.sla": "Müdahale hedefleri değiştirildi",
  "settings.retention": "Saklama süreleri değiştirildi",
  "settings.digest": "Günlük özet ayarı değiştirildi",
  "settings.export": "Yapılandırma yedeği indirildi",
  "settings.import": "Yapılandırma yedeği geri yüklendi",
  "notification.test": "Deneme bildirimi gönderildi",
  "software.create": "Yazılım kuralı oluşturuldu",
  "software.update": "Yazılım kuralı güncellendi",
  "software.delete": "Yazılım kuralı silindi",
  "audit.seal": "İşlem kaydı mühürlendi",
  "settings.alerting": "Uyarı sonrası kurallar değiştirildi",
  "settings.upkeep": "Günlük bakım ayarı değiştirildi",
  "settings.network": "Panelin ağ kısıtlaması değiştirildi",
  "system.backup": "Veritabanı yedeği alındı",
  "host.asset": "Varlık bilgisi değiştirildi",
  "host.remove_stale": "Sessiz bilgisayarlar silindi",
  "case.evidence": "Vakaya delil kaydedildi",
  "settings.access": "Parola ve giriş ilkesi değiştirildi",
  "user.data_export": "Kullanıcının verileri indirildi",
  "user.anonymize": "Kullanıcı silindi ve adı kayıtlardan çıkarıldı",
  "auth.logout": "Oturum kapatıldı",
  "auth.session_end": "Açık oturum sonlandırıldı",
  "agent.block": "Ajan engellendi",
  "agent.unblock": "Ajanın engeli kaldırıldı",
  "agent.renew_key": "Ajanın erişim anahtarı yenilendi",
  "enrollment.key_create": "Süreli kayıt anahtarı oluşturuldu",
  "enrollment.key_delete": "Süreli kayıt anahtarı silindi",
  "case.merge": "Vakalar birleştirildi",
  "case.review": "Olay sonrası değerlendirme kaydedildi",
  "host.note": "Bilgisayar günlüğüne not eklendi",
  "host.note_delete": "Bilgisayar günlüğünden not silindi",
  "system.support": "Destek dosyası indirildi",
  "settings.oncall": "Nöbet çizelgesi değiştirildi",
  "settings.weekly": "Haftalık rapor ayarı değiştirildi",
  "settings.timezone": "Saat dilimi değiştirildi",
  "settings.announcement": "Duyuru değiştirildi",
};

function auditDetail(entry: AuditEntry): string {
  if (!entry.details) return "";
  return Object.entries(entry.details)
    .map(([key, value]) => {
      if (value && typeof value === "object" && "old" in value && "new" in value) {
        const change = value as { old: unknown; new: unknown };
        return `${key}: ${JSON.stringify(change.old)} yerine ${JSON.stringify(change.new)}`;
      }
      return `${key}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`;
    })
    .join("; ");
}

function AuditLog() {
  const [offset, setOffset] = useState(0);
  const audit = useQuery({
    queryKey: ["audit", offset],
    queryFn: () => api.get<Page<AuditEntry>>(`/audit${query({ limit: AUDIT_LIMIT, offset })}`),
    refetchInterval: 30_000,
  });
  const verification = useMutation({ mutationFn: () => api.get<AuditVerification>("/audit/verify") });
  const verdict = verification.data ? auditVerdict(verification.data) : null;

  return (
    <Card
      title="İşlem Kaydı"
      note="Yöneticilerin panelde yaptığı işlemler; her kayıt bir öncekinin özetine bağlıdır"
      actions={
        <button className="btn small" onClick={() => verification.mutate()} disabled={verification.isPending}>
          {verification.isPending ? "Doğrulanıyor" : "Bütünlüğü doğrula"}
        </button>
      }
      flush
    >
      <ErrorNotice error={audit.error} />
      <ErrorNotice error={verification.error} />
      {verdict && (
        <div className={`notice ${verdict.ok ? "success" : "error"}`} style={{ margin: 12 }}>
          {verdict.text}
        </div>
      )}
      {audit.isLoading ? (
        <Loading />
      ) : !audit.data?.items.length ? (
        <Empty title="Kayıt bulunmuyor" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Kullanıcı</th>
                <th>İşlem</th>
                <th>Hedef</th>
                <th>Ayrıntı</th>
                <th>Adres</th>
              </tr>
            </thead>
            <tbody>
              {audit.data.items.map((entry) => (
                <tr key={entry.id}>
                  <td className="num">{formatDateTime(entry.ts)}</td>
                  <td>{entry.username}</td>
                  <td>{ACTION_LABEL[entry.action] ?? entry.action}</td>
                  <td className="mono">{entry.target || "-"}</td>
                  <td className="cell-sub" style={{ maxWidth: 420 }}>
                    {auditDetail(entry) || "-"}
                  </td>
                  <td className="mono">{entry.address || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pagination total={audit.data?.total ?? 0} limit={AUDIT_LIMIT} offset={offset} onChange={setOffset} />
    </Card>
  );
}

export function SettingsPage() {
  const { isAdmin } = useAuth();
  const tabs: { value: Tab; label: string; admin?: boolean }[] = [
    { value: "agents", label: "Ajan Kurulumu", admin: true },
    { value: "thresholds", label: "Tespit Kuralları" },
    { value: "integrations", label: "Entegrasyonlar" },
    { value: "notifications", label: "Bildirimler" },
    { value: "storage", label: "Saklama ve Yedek" },
    { value: "keys", label: "API Anahtarları", admin: true },
    { value: "users", label: "Kullanıcılar", admin: true },
    { value: "audit", label: "İşlem Kaydı", admin: true },
    { value: "privacy", label: "Erişim ve Gizlilik" },
    { value: "account", label: "Hesabım" },
  ];
  const visible = tabs.filter((tab) => !tab.admin || isAdmin);
  const linked = new URLSearchParams(useLocation().search).get("tab");
  const [tab, setTab] = useState<Tab>(visible.find((item) => item.value === linked)?.value ?? visible[0].value);

  return (
    <>
      <PageHeader title="Ayarlar" subtitle="Ajan kaydı, tespit kuralları, entegrasyonlar ve kullanıcı yönetimi" />
      <div className="tabs" role="tablist">
        {visible.map((item) => (
          <button
            key={item.value}
            role="tab"
            aria-selected={tab === item.value}
            className={`tab ${tab === item.value ? "active" : ""}`}
            onClick={() => setTab(item.value)}
          >
            {item.label}
          </button>
        ))}
      </div>
      {tab === "agents" && <AgentSetup />}
      {tab === "thresholds" && <ThresholdsForm readOnly={!isAdmin} />}
      {tab === "integrations" && <Integrations />}
      {tab === "notifications" && <NotificationSettings isAdmin={isAdmin} />}
      {tab === "storage" && <StorageSettings isAdmin={isAdmin} />}
      {tab === "keys" && <ApiKeys />}
      {tab === "users" && <Users />}
      {tab === "audit" && (
        <div className="stack">
          <AuditSeal />
          <AuditLog />
        </div>
      )}
      {tab === "privacy" && <AccessAndPrivacy isAdmin={isAdmin} />}
      {tab === "account" && <Account />}
    </>
  );
}
