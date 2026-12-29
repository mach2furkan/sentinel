import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Plus, Send, ShieldCheck, Trash2, Upload } from "lucide-react";
import { Fragment, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { readSeal, sealVerdict, type AccessPolicy, type SoftwareRule, type SoftwareRuleInput } from "../lib/assurance";
import { assuranceApi } from "../lib/assuranceApi";
import { formatDateTime, formatNumber, SEVERITY_LABEL } from "../lib/format";
import type { Notifications } from "../lib/governanceApi";
import type { CaseSeverity } from "../lib/workbenchApi";
import { NetworkCard } from "./Stewardship";
import { Card, Drawer, Empty, ErrorNotice, Loading, SeverityBadge, StateBadge } from "./ui";

/** Saves text the page already has as a file. */
export function saveFile(name: string, text: string) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  link.download = name;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

/** A button that downloads a file from the server and says so when that fails. */
export function DownloadButton({ run, title, children }: { run: () => Promise<void>; title?: string; children: ReactNode }) {
  const save = useMutation({ mutationFn: run });
  return (
    <>
      <button className="btn small" title={title} disabled={save.isPending} onClick={() => save.mutate()}>
        <Download size={13} /> {children}
      </button>
      {save.error && (
        <span className="field-hint" role="alert" style={{ color: "var(--danger-text)" }}>
          {save.error.message}
        </span>
      )}
    </>
  );
}

// Software policy ---------------------------------------------------------------------------

const KIND_LABEL = { forbidden: "Yasak", minimum: "En düşük sürüm" } as const;
const EMPTY_RULE: SoftwareRuleInput = { kind: "forbidden", pattern: "", minimum: "", severity: "medium", note: "", enabled: true };

function RuleDrawer({ rule, onClose }: { rule: SoftwareRule | null; onClose: () => void }) {
  const client = useQueryClient();
  const [form, setForm] = useState<SoftwareRuleInput>(() => {
    if (!rule) return EMPTY_RULE;
    const { kind, pattern, minimum, severity, note, enabled } = rule;
    return { kind, pattern, minimum, severity, note, enabled };
  });
  const save = useMutation({
    mutationFn: () => assuranceApi.saveSoftwareRule(rule?.id ?? null, form),
    onSuccess: async () => {
      await Promise.all(["software-policy", "alerts", "overview"].map((key) => client.invalidateQueries({ queryKey: [key] })));
      onClose();
    },
  });
  return (
    <Drawer
      title={rule ? "Yazılım Kuralı" : "Yeni Yazılım Kuralı"}
      subtitle="Kaydedilince bütün bilgisayarların bilinen yazılım listesi hemen denetlenir"
      onClose={onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="software-rule" disabled={save.isPending}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="software-rule"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        <label className="field">
          <span className="field-label">Kural türü</span>
          <select className="select" value={form.kind} onChange={(event) => setForm({ ...form, kind: event.target.value as SoftwareRuleInput["kind"] })}>
            <option value="forbidden">Yasak program (kurulu olmamalı)</option>
            <option value="minimum">En düşük sürüm (daha eskisi olmamalı)</option>
          </select>
        </label>
        <label className="field">
          <span className="field-label">Program adı</span>
          <input className="input" required minLength={2} maxLength={200} value={form.pattern} placeholder="AnyDesk*" onChange={(event) => setForm({ ...form, pattern: event.target.value })} />
          <span className="field-hint">Büyük küçük harf ayrılmaz. Yıldız her metnin yerine geçer: "Java*" Java ile başlayan her programdır.</span>
        </label>
        {form.kind === "minimum" && (
          <label className="field">
            <span className="field-label">İzin verilen en düşük sürüm</span>
            <input className="input mono" required maxLength={80} value={form.minimum} placeholder="3.0.8" onChange={(event) => setForm({ ...form, minimum: event.target.value })} />
            <span className="field-hint">Sürümünü bildirmeyen programlar denetlenemez.</span>
          </label>
        )}
        <label className="field">
          <span className="field-label">Önem</span>
          <select className="select" value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value as CaseSeverity })}>
            {(["critical", "high", "medium", "low"] as const).map((item) => (
              <option key={item} value={item}>
                {SEVERITY_LABEL[item]}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Açıklama</span>
          <textarea className="input" rows={3} maxLength={500} value={form.note} placeholder="Uyarıda gösterilir" onChange={(event) => setForm({ ...form, note: event.target.value })} />
        </label>
        <label className="row">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Kural etkin
        </label>
      </form>
    </Drawer>
  );
}

export function SoftwarePolicy() {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const [editing, setEditing] = useState<SoftwareRule | "new" | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  const query = useQuery({ queryKey: ["software-policy"], queryFn: assuranceApi.softwareRules, refetchInterval: 60_000 });
  const remove = useMutation({
    mutationFn: assuranceApi.deleteSoftwareRule,
    onSettled: () => Promise.all(["software-policy", "alerts", "overview"].map((key) => client.invalidateQueries({ queryKey: [key] }))),
  });
  const rules = query.data?.rules;
  return (
    <>
      <Card
        title="Yazılım İlkesi"
        note="Kurala uymayan bilgisayarlarda uyarı açılır; program kaldırılınca veya güncellenince kendiliğinden kapanır"
        flush
        actions={
          isAdmin && (
            <button className="btn small primary" onClick={() => setEditing("new")}>
              <Plus size={14} /> Yeni Kural
            </button>
          )
        }
      >
        <ErrorNotice error={query.error ?? remove.error} />
        {query.isLoading ? (
          <Loading />
        ) : !rules?.length ? (
          !query.error && <Empty title="Yazılım kuralı yok">Kurumda istenmeyen programları ve izin verilen en düşük sürümleri burada tanımlayın.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Program</th>
                  <th>Kural</th>
                  <th>Önem</th>
                  <th className="right">Uymayan</th>
                  {isAdmin && <th aria-label="İşlemler" />}
                </tr>
              </thead>
              <tbody>
                {rules.map((rule) => (
                  <Fragment key={rule.id}>
                    <tr>
                      <td className="wb-wrap">
                        <div className="cell-title">{rule.pattern}</div>
                        {rule.note && <div className="cell-sub">{rule.note}</div>}
                      </td>
                      <td>
                        {KIND_LABEL[rule.kind]} {rule.minimum && <span className="mono">{rule.minimum}</span>}
                        {!rule.enabled && <div className="cell-sub">Kapalı</div>}
                      </td>
                      <td>
                        <SeverityBadge severity={rule.severity} />
                      </td>
                      <td className="right">
                        {rule.host_count ? (
                          <button className="btn small" aria-expanded={open === rule.id} onClick={() => setOpen(open === rule.id ? null : rule.id)}>
                            {formatNumber(rule.host_count)} bilgisayar
                          </button>
                        ) : (
                          <span className="muted">Yok</span>
                        )}
                      </td>
                      {isAdmin && (
                        <td className="right">
                          <div className="user-actions">
                            <button className="btn small" onClick={() => setEditing(rule)}>
                              Düzenle
                            </button>
                            <button
                              className="btn small icon danger"
                              aria-label={`${rule.pattern} kuralını sil`}
                              disabled={remove.isPending}
                              onClick={() => window.confirm(`${rule.pattern} kuralı silinsin mi? Açtığı uyarılar kapanır.`) && remove.mutate(rule.id)}
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </td>
                      )}
                    </tr>
                    {open === rule.id && (
                      <tr>
                        <td colSpan={isAdmin ? 5 : 4}>
                          <div className="wb-chips">
                            {rule.hosts.map((host) => (
                              <Link className="badge" key={host.host_id} to={`/hosts/${host.host_id}?tab=software`} title={host.programs.map((item) => `${item.name} ${item.version}`).join(", ")}>
                                {host.name} <span className="muted mono">{host.programs[0]?.version}</span>
                              </Link>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {editing && <RuleDrawer rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </>
  );
}

// E-mail ----------------------------------------------------------------------------------------

export function MailCard({ mail, isAdmin }: { mail: Notifications["mail"]; isAdmin: boolean }) {
  const client = useQueryClient();
  const test = useMutation({ mutationFn: assuranceApi.testMail, onSettled: () => client.invalidateQueries({ queryKey: ["notifications"] }) });
  return (
    <Card
      title="E-posta"
      note="Yeni uyarılar ve günlük özet, kurumun posta sunucusu üzerinden gönderilir"
      actions={
        <div className="row">
          <StateBadge value={mail.enabled ? !mail.last_error : null} on="Çalışıyor" off="Hata" />
          {isAdmin && (
            <button className="btn small" disabled={!mail.enabled || test.isPending} onClick={() => test.mutate()}>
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
            {test.data.ok ? `Posta sunucusu iletiyi ${test.data.milliseconds} ms içinde kabul etti.` : `Gönderilemedi: ${test.data.error}`}
          </div>
        )}
        {mail.enabled ? (
          <dl className="dl">
            <dt>Alıcı</dt>
            <dd className="num">{formatNumber(mail.receivers)}</dd>
            <dt>Gönderilen ileti</dt>
            <dd className="num">{formatNumber(mail.sent)}</dd>
            <dt>Gönderilemeyen</dt>
            <dd className="num">{formatNumber(mail.failed)}</dd>
            <dt>Son gönderim</dt>
            <dd>{mail.deliveries[0] ? `${formatDateTime(mail.deliveries[0].ts)} · ${mail.deliveries[0].ok ? "kabul edildi" : mail.deliveries[0].error}` : "Yok"}</dd>
          </dl>
        ) : (
          <p className="muted">
            Posta sunucusu tanımlı değil. Sunucuda SENTINEL_SMTP_HOST, SENTINEL_SMTP_FROM ve SENTINEL_SMTP_TO değişkenleri tanımlandığında çalışır.
          </p>
        )}
      </div>
    </Card>
  );
}

// Audit seal ---------------------------------------------------------------------------------------

export function AuditSeal() {
  const client = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const [problem, setProblem] = useState<Error | null>(null);
  const seal = useMutation({
    mutationFn: assuranceApi.seal,
    onSuccess: (value) => {
      saveFile(`sentinel-muhur-${value.last_id}.json`, JSON.stringify(value, null, 2));
      return client.invalidateQueries({ queryKey: ["audit"] });
    },
  });
  const check = useMutation({ mutationFn: assuranceApi.checkSeal });
  const read = async (file: File | undefined) => {
    check.reset();
    setProblem(null);
    if (!file) return;
    const value = readSeal(await file.text());
    if (value) check.mutate(value);
    else setProblem(new Error("Bu dosya bir işlem kaydı mührü değil"));
  };
  return (
    <Card title="Mühür" note="İşlem kaydının o anki sonunu gösteren küçük bir dosya; sunucunun dışında saklanır">
      <div className="stack">
        <ErrorNotice error={problem ?? seal.error ?? check.error} />
        {check.data && <div className={`notice ${check.data.valid ? "success" : "error"}`}>{sealVerdict(check.data)}</div>}
        <div className="row">
          <button className="btn" disabled={seal.isPending} onClick={() => seal.mutate()}>
            <ShieldCheck size={14} /> Mühür İndir
          </button>
          <button className="btn" disabled={check.isPending} onClick={() => input.current?.click()}>
            <Upload size={14} /> Mühürle Karşılaştır
          </button>
          <input
            ref={input}
            type="file"
            accept="application/json,.json"
            hidden
            aria-label="Mühür dosyası"
            onChange={(event) => {
              void read(event.target.files?.[0]);
              event.target.value = "";
            }}
          />
        </div>
        <p className="field-hint">
          Zincir denetimi, tablonun tamamını yeniden yazabilen birini veya sondan silinen kayıtları göremez. Daha önce indirilmiş bir mühür ikisini de ortaya çıkarır.
        </p>
      </div>
    </Card>
  );
}

// Access policy and personal data -----------------------------------------------------------------------

function AccessForm({ saved, isAdmin }: { saved: AccessPolicy; isAdmin: boolean }) {
  const client = useQueryClient();
  const [form, setForm] = useState(saved);
  const save = useMutation({
    mutationFn: () => assuranceApi.saveAccess(form),
    onSuccess: (value) => client.setQueryData(["access-policy"], value),
  });
  const option = (key: "mixed" | "block_common" | "admin_2fa", label: string, hint: string) => (
    <label className="row" style={{ alignItems: "flex-start" }}>
      <input type="checkbox" style={{ marginTop: 3 }} disabled={!isAdmin} checked={form[key]} onChange={(event) => setForm({ ...form, [key]: event.target.checked })} />
      <span>
        {label}
        <span className="field-hint" style={{ display: "block" }}>
          {hint}
        </span>
      </span>
    </label>
  );
  return (
    <Card title="Parola ve Giriş İlkesi" note="Yeni belirlenen parolalara uygulanır; eskiler değiştirilene kadar geçerlidir">
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate();
        }}
      >
        <ErrorNotice error={save.error} />
        {save.isSuccess && <div className="notice success">İlke kaydedildi.</div>}
        <label className="field">
          <span className="field-label">En az parola uzunluğu</span>
          <input
            className="input"
            type="number"
            min={8}
            max={64}
            required
            disabled={!isAdmin}
            value={form.min_length || ""}
            onChange={(event) => setForm({ ...form, min_length: Number(event.target.value) })}
          />
        </label>
        {option("mixed", "Karışık karakter iste", "Küçük harf, büyük harf, rakam ve simgeden en az üçü bulunmalı.")}
        {option("block_common", "Yaygın parolaları reddet", "Sızıntı listelerinin başındaki parolalar ve kullanıcı adının kendisi kabul edilmez.")}
        {option("admin_2fa", "Yöneticilerde iki adımlı doğrulamayı zorunlu kıl", "Doğrulamayı açmamış yönetici, açana kadar yalnızca görüntüleme yapabilir.")}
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

export function AccessAndPrivacy({ isAdmin }: { isAdmin: boolean }) {
  const access = useQuery({ queryKey: ["access-policy"], queryFn: assuranceApi.access });
  const inventory = useQuery({ queryKey: ["privacy"], queryFn: assuranceApi.privacy });
  return (
    <div className="stack">
      <ErrorNotice error={access.error ?? inventory.error} />
      {access.data ? <AccessForm key={JSON.stringify(access.data)} saved={access.data} isAdmin={isAdmin} /> : !access.error && <Loading />}
      {isAdmin && <NetworkCard />}
      <Card title="Kişisel Veri Envanteri" note="Sistemin kişilerle ilgili ne sakladığı, ne için ve ne kadar süreyle" flush>
        {!inventory.data ? (
          !inventory.error && <Loading />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Kayıt</th>
                  <th>İçerdiği veri</th>
                  <th>Amaç</th>
                  <th>Saklama</th>
                  <th className="right">Adet</th>
                </tr>
              </thead>
              <tbody>
                {inventory.data.map((item) => (
                  <tr key={item.title}>
                    <td className="cell-title">{item.title}</td>
                    <td className="wb-wrap">{item.data}</td>
                    <td className="wb-wrap">{item.purpose}</td>
                    <td className="wb-wrap">{item.retention}</td>
                    <td className="right num">{formatNumber(item.records)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card title="Kişinin Verisi">
        <p>
          Herkes kendi hesabına ait verileri <b>Hesabım</b> sekmesinden indirebilir. Yöneticiler <b>Kullanıcılar</b> sekmesinde ayrılan bir kişinin hesabını silip adını uyarı, not ve vakalardan
          çıkarabilir. İşlem kaydı bunun dışındadır: kayıtlar birbirine özetle bağlıdır ve adı değiştirmek zinciri bozar.
        </p>
      </Card>
    </div>
  );
}

export function OwnData({ username }: { username: string }) {
  return (
    <Card title="Verilerim" note="Hesabınıza bağlı bütün kayıtlar: uyarılar, notlar, vakalar ve işlem kaydı">
      <DownloadButton run={() => assuranceApi.ownData(username)}>Verilerimi indir</DownloadButton>
    </Card>
  );
}
