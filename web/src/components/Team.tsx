import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Copy, KeyRound, LogOut, Megaphone, Plus, Trash2, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { formatDate, formatDateTime, formatNumber, formatPercent, formatRate, formatRelative, SEVERITY_LABEL } from "../lib/format";
import { clockToMinute, minuteToClock, zoneText, type Resolution } from "../lib/governance";
import { bulkAlerts, listUsers, type BulkAction } from "../lib/respondApi";
import {
  APPEARANCE_KEY,
  applyAppearance,
  chunks,
  clientName,
  readAppearance,
  SIZES,
  type Appearance,
} from "../lib/team";
import { teamApi, type AlertGroup, type Announcement, type HourlyMetric, type Oncall, type OncallRules, type WeeklyRules } from "../lib/teamApi";
import type { CaseDetail } from "../lib/workbenchApi";
import { workbenchApi } from "../lib/workbenchApi";
import { TimeChart } from "./Chart";
import { ResolutionSelect } from "./Governance";
import { Card, Drawer, Empty, ErrorNotice, Loading, Segmented, SeverityBadge } from "./ui";
import "../pages/Workbench.css";
import "../pages/Governance.css";

const LOCAL_OFFSET = -new Date().getTimezoneOffset();
const WEEKDAYS = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"];

const submit = (run: () => void) => (event: FormEvent) => {
  event.preventDefault();
  run();
};

// Account: sessions and appearance -----------------------------------------------------------------------

export function SessionsCard() {
  const client = useQueryClient();
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: teamApi.sessions, refetchInterval: 60_000 });
  const end = useMutation({ mutationFn: teamApi.endSession, onSettled: () => client.invalidateQueries({ queryKey: ["sessions"] }) });
  return (
    <Card title="Açık Oturumlar" note="Tanımadığınız bir oturum görürseniz sonlandırın ve parolanızı değiştirin" flush>
      <ErrorNotice error={sessions.error ?? end.error} />
      {!sessions.data ? (
        sessions.isLoading && <Loading />
      ) : (
        <div className="table-wrap" style={{ maxHeight: 340, overflowY: "auto" }}>
          <table className="table">
            <thead>
              <tr>
                <th>İstemci</th>
                <th>Adres</th>
                <th>Son kullanım</th>
                <th aria-label="İşlemler" />
              </tr>
            </thead>
            <tbody>
              {sessions.data.map((item) => (
                <tr key={item.id}>
                  <td title={item.client}>
                    <div className="cell-title">{clientName(item.client)}</div>
                    <div className="cell-sub">Giriş {formatDateTime(item.created_at)}</div>
                  </td>
                  <td className="mono">{item.address || "-"}</td>
                  <td className="num">{item.current ? "Bu oturum" : formatRelative(item.last_used)}</td>
                  <td className="right">
                    {!item.current && (
                      <button className="btn small" disabled={end.isPending} onClick={() => end.mutate(item.id)}>
                        <LogOut size={13} /> Sonlandır
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function AppearanceCard() {
  const [value, setValue] = useState(() => readAppearance(localStorage.getItem(APPEARANCE_KEY)));
  const change = (part: Partial<Appearance>) => {
    const next = { ...value, ...part };
    setValue(next);
    localStorage.setItem(APPEARANCE_KEY, JSON.stringify(next));
    applyAppearance(next);
  };
  return (
    <Card title="Görünüm" note="Yalnızca bu tarayıcıda geçerlidir">
      <div className="stack">
        <div className="row" style={{ flexWrap: "wrap" }}>
          <span className="field-label">Yazı boyutu</span>
          <Segmented value={value.size} onChange={(size) => change({ size })} options={SIZES.map((size) => ({ value: size, label: `%${size}` }))} />
        </div>
        <label className="row">
          <input type="checkbox" checked={value.contrast} onChange={(event) => change({ contrast: event.target.checked })} /> Yüksek karşıtlık
        </label>
        <label className="row">
          <input type="checkbox" checked={value.calm} onChange={(event) => change({ calm: event.target.checked })} /> Hareketleri azalt
        </label>
      </div>
    </Card>
  );
}

// Enrollment --------------------------------------------------------------------------------------------------

const KEY_STATE = { active: ["good", "Geçerli"], expired: ["info", "Süresi doldu"], used: ["info", "Kullanıldı"] } as const;
const KEY_HOURS = [
  { value: 1, label: "1 saat" },
  { value: 24, label: "1 gün" },
  { value: 168, label: "7 gün" },
  { value: 720, label: "30 gün" },
];

export function EnrollmentKeysCard() {
  const client = useQueryClient();
  const [form, setForm] = useState({ name: "", tag: "", hours: 24, uses: "" });
  const keys = useQuery({ queryKey: ["enrollment", "keys"], queryFn: teamApi.keys });
  const refresh = () => client.invalidateQueries({ queryKey: ["enrollment", "keys"] });
  const create = useMutation({
    mutationFn: () => teamApi.createKey({ name: form.name, tag: form.tag, hours: form.hours, max_uses: form.uses ? Number(form.uses) : null }),
    onSuccess: () => {
      setForm({ ...form, name: "" });
      return refresh();
    },
  });
  const remove = useMutation({ mutationFn: teamApi.deleteKey, onSettled: refresh });
  return (
    <Card title="Süreli Kayıt Anahtarları" note="Ortak anahtarı paylaşmadan toplu kurulum: süresi ve kullanım sayısı sınırlıdır, kaydolan bilgisayarı kendiliğinden etiketler">
      <div className="stack">
        <ErrorNotice error={keys.error ?? create.error ?? remove.error} />
        {create.data?.key && (
          <div className="notice success">
            <b>{create.data.name}</b> anahtarı yalnızca şimdi gösterilir:
            <div className="row" style={{ marginTop: 6 }}>
              <span className="code-block" style={{ flex: 1 }}>{create.data.key}</span>
              <button className="btn" onClick={() => navigator.clipboard.writeText(create.data?.key ?? "")}>
                <Copy size={14} /> Kopyala
              </button>
            </div>
          </div>
        )}
        <form className="gv-inline" onSubmit={submit(() => create.mutate())}>
          <label className="field">
            <span className="field-label">Ad</span>
            <input className="input" required minLength={3} maxLength={64} placeholder="Laboratuvar kurulumu" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
          </label>
          <label className="field">
            <span className="field-label">Etiket (isteğe bağlı)</span>
            <input className="input" maxLength={32} value={form.tag} onChange={(event) => setForm({ ...form, tag: event.target.value })} />
          </label>
          <label className="field">
            <span className="field-label">Geçerlilik</span>
            <select className="select" value={form.hours} onChange={(event) => setForm({ ...form, hours: Number(event.target.value) })}>
              {KEY_HOURS.map((item) => (
                <option key={item.value} value={item.value}>{item.label}</option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">En çok bilgisayar</span>
            <input className="input" type="number" min={1} max={10000} placeholder="Sınırsız" value={form.uses} onChange={(event) => setForm({ ...form, uses: event.target.value })} />
          </label>
          <button className="btn primary" type="submit" disabled={create.isPending}>
            <Plus size={14} /> Oluştur
          </button>
        </form>
        {keys.data?.length ? (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Anahtar</th>
                  <th>Etiket</th>
                  <th>Durum</th>
                  <th className="right">Kayıt</th>
                  <th>Bitiş</th>
                  <th aria-label="İşlemler" />
                </tr>
              </thead>
              <tbody>
                {keys.data.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <div className="cell-title">{item.name}</div>
                      <div className="cell-sub mono">{item.prefix}…</div>
                    </td>
                    <td>{item.tag || "-"}</td>
                    <td>
                      <span className="badge">
                        <span className={`dot ${KEY_STATE[item.state][0]}`} />
                        {KEY_STATE[item.state][1]}
                      </span>
                    </td>
                    <td className="right num">{item.uses}{item.max_uses ? ` / ${item.max_uses}` : ""}</td>
                    <td className="num">{formatDateTime(item.expires_at)}</td>
                    <td className="right">
                      <button className="btn icon small" aria-label={`${item.name} anahtarını sil`} disabled={remove.isPending} onClick={() => remove.mutate(item.id)}>
                        <Trash2 size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          keys.data && <Empty title="Süreli anahtar yok" />
        )}
      </div>
    </Card>
  );
}

export function BlockedAgentsCard() {
  const client = useQueryClient();
  const blocked = useQuery({ queryKey: ["enrollment", "blocked"], queryFn: teamApi.blocked });
  const unblock = useMutation({ mutationFn: teamApi.unblock, onSettled: () => client.invalidateQueries({ queryKey: ["enrollment"] }) });
  if (!blocked.data?.length) return <ErrorNotice error={blocked.error} />;
  return (
    <Card title="Engellenen Ajanlar" note="Engel kalkınca ajan birkaç dakika içinde kendiliğinden yeniden kaydolur; bunun için kayıt anahtarının geçerli olması gerekir" flush>
      <ErrorNotice error={unblock.error} />
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th>Bilgisayar</th>
              <th>Gerekçe</th>
              <th>Engelleyen</th>
              <th aria-label="İşlemler" />
            </tr>
          </thead>
          <tbody>
            {blocked.data.map((item) => (
              <tr key={item.machine_id}>
                <td>{item.host_id ? <Link to={`/hosts/${item.host_id}`}>{item.hostname}</Link> : item.hostname}</td>
                <td className="wb-wrap">{item.reason || "-"}</td>
                <td>
                  {item.blocked_by}
                  <div className="cell-sub">{formatDateTime(item.blocked_at)}</div>
                </td>
                <td className="right">
                  <button className="btn small" disabled={unblock.isPending} onClick={() => unblock.mutate(item.machine_id)}>
                    Engeli kaldır
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

/** Blocking the agent of a computer and making its access key worthless. */
export function AgentTrust({ hostId, name }: { hostId: string; name: string }) {
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const blocked = useQuery({ queryKey: ["enrollment", "blocked"], queryFn: teamApi.blocked });
  const entry = blocked.data?.find((item) => item.host_id === hostId);
  const done = () => client.invalidateQueries({ queryKey: ["enrollment"] });
  const block = useMutation({ mutationFn: () => teamApi.block(hostId, reason), onSuccess: done });
  const unblock = useMutation({ mutationFn: teamApi.unblock, onSuccess: done });
  const renew = useMutation({ mutationFn: () => teamApi.renewKey(hostId) });
  return (
    <>
      <button className="btn" onClick={() => setOpen(true)}>
        <KeyRound size={14} /> {entry ? "Engelli" : "Ajan"}
      </button>
      {open && (
        <Drawer title="Ajan erişimi" subtitle={name} onClose={() => setOpen(false)}>
          <div className="stack">
            <ErrorNotice error={blocked.error ?? block.error ?? unblock.error ?? renew.error} />
            {renew.isSuccess && <div className="notice success">Eski anahtar geçersiz. Ajan bir sonraki bildiriminde yeni anahtar alır.</div>}
            {entry ? (
              <>
                <div className="notice error">
                  {entry.blocked_by} tarafından {formatDateTime(entry.blocked_at)} tarihinde engellendi. {entry.reason}
                </div>
                <div>
                  <button className="btn primary" disabled={unblock.isPending} onClick={() => unblock.mutate(entry.machine_id)}>Engeli kaldır</button>
                </div>
              </>
            ) : (
              <>
                <div>
                  <h3 className="field-label">Erişim anahtarını yenile</h3>
                  <p className="muted">Anahtarın kopyalandığından şüphelenirseniz yenileyin. Ajan kayıt anahtarıyla kendiliğinden yeniden kaydolur, geçmiş veriler korunur. Ajan süreli bir anahtarla kurulduysa ve o anahtarın süresi dolduysa, önce bilgisayardaki agent.toml dosyasına geçerli bir kayıt anahtarı yazın.</p>
                  <button className="btn" disabled={renew.isPending} onClick={() => renew.mutate()}>
                    <KeyRound size={14} /> Anahtarı yenile
                  </button>
                </div>
                <form className="stack" onSubmit={submit(() => block.mutate())}>
                  <h3 className="field-label">Ajanı engelle</h3>
                  <p className="muted">Sunucu bu bilgisayardan artık veri kabul etmez. Çalınan veya güvenilmeyen bilgisayarlar için kullanın; geçmiş veriler korunur.</p>
                  <label className="field">
                    <span className="field-label">Gerekçe</span>
                    <input className="input" maxLength={500} value={reason} onChange={(event) => setReason(event.target.value)} />
                  </label>
                  <div>
                    <button className="btn danger" type="submit" disabled={block.isPending}>
                      <Ban size={14} /> Ajanı engelle
                    </button>
                  </div>
                </form>
              </>
            )}
          </div>
        </Drawer>
      )}
    </>
  );
}

// Alerts by rule --------------------------------------------------------------------------------------------------

export function AlertGroups() {
  const { isAdmin, user } = useAuth();
  const client = useQueryClient();
  const [opened, setOpened] = useState<string | null>(null);
  const [resolution, setResolution] = useState<Resolution | "">("");
  const groups = useQuery({ queryKey: ["alerts", "groups"], queryFn: teamApi.alertGroups, refetchInterval: 30_000 });
  const bulk = useMutation({
    mutationFn: async ({ group, action }: { group: AlertGroup; action: BulkAction }) => {
      let changed = 0;
      for (const ids of chunks(group.ids)) {
        const result = await bulkAlerts(ids, action, action === "assign" ? (user?.username ?? null) : null, action === "resolve" ? resolution || null : null);
        changed += result.changed.length;
      }
      return changed;
    },
    onSettled: () => {
      for (const key of ["alerts", "alert", "overview", "hosts", "host", "sla", "executive"]) client.invalidateQueries({ queryKey: [key] });
    },
  });
  const run = (group: AlertGroup, action: BulkAction) => {
    if (action === "resolve" && !window.confirm(`${group.title}: ${group.alerts} uyarı kapatılsın mı?`)) return;
    bulk.mutate({ group, action });
  };
  if (!groups.data) return groups.error ? <ErrorNotice error={groups.error} /> : <Loading />;
  return (
    <section className="card">
      <ErrorNotice error={bulk.error} />
      {bulk.isSuccess && <div className="notice success" role="status">{bulk.data} uyarı güncellendi.</div>}
      {groups.data.truncated && <div className="notice">En yeni {formatNumber(groups.data.alerts)} uyarı gruplandı.</div>}
      {groups.data.groups.length === 0 ? (
        <Empty title="Etkin uyarı yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Önem</th>
                <th>Neden</th>
                <th className="right">Uyarı</th>
                <th>Bilgisayar</th>
                <th className="right">Sahipsiz</th>
                <th>Son görülme</th>
              </tr>
            </thead>
            <tbody>
              {groups.data.groups.map((group) => [
                <tr key={group.key}>
                  <td><SeverityBadge severity={group.severity} /></td>
                  <td className="wb-wrap">
                    <button className="tm-link cell-title" aria-expanded={opened === group.key} onClick={() => setOpened(opened === group.key ? null : group.key)}>
                      {group.title}
                    </button>
                    <div className="cell-sub mono">{group.key}</div>
                  </td>
                  <td className="right num">{group.alerts}</td>
                  <td className="wb-wrap">
                    {group.hosts.slice(0, 3).map((host) => host.name).join(", ")}
                    {group.hosts.length > 3 && ` ve ${group.hosts.length - 3} diğeri`}
                  </td>
                  <td className="right num">{group.unowned}</td>
                  <td className="num" title={formatDateTime(group.last_seen)}>{formatRelative(group.last_seen)}</td>
                </tr>,
                opened === group.key && (
                  <tr key={`${group.key} open`}>
                    <td colSpan={6}>
                      <div className="stack">
                        <div className="wb-chips">
                          {group.hosts.map((host) => (
                            <Link key={host.host_id} className="badge" to={`/hosts/${host.host_id}?tab=alerts`}>{host.name}</Link>
                          ))}
                        </div>
                        {isAdmin && (
                          <div className="row" style={{ flexWrap: "wrap" }}>
                            <button className="btn small" disabled={bulk.isPending || group.open === 0} onClick={() => run(group, "acknowledge")}>Grubu incelemeye al</button>
                            <button className="btn small" disabled={bulk.isPending} onClick={() => run(group, "assign")}>Grubu bana ata</button>
                            <ResolutionSelect value={resolution} onChange={setResolution} />
                            <button className="btn small" disabled={bulk.isPending} onClick={() => run(group, "resolve")}>Grubu kapat</button>
                          </div>
                        )}
                      </div>
                    </td>
                  </tr>
                ),
              ])}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// Cases ----------------------------------------------------------------------------------------------------------------

export function MergeCase({ item }: { item: CaseDetail }) {
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [source, setSource] = useState("");
  const cases = useQuery({ queryKey: ["cases", "merge"], queryFn: () => workbenchApi.cases("", 100, 0), enabled: open });
  const merge = useMutation({
    mutationFn: () => teamApi.mergeCase(item.id, Number(source)),
    onSuccess: async () => {
      setOpen(false);
      setSource("");
      await client.invalidateQueries({ queryKey: ["cases"] });
    },
  });
  if (item.status === "closed") return null;
  const others = (cases.data?.items ?? []).filter((other) => other.id !== item.id && other.status !== "closed");
  return (
    <>
      <button className="btn" onClick={() => setOpen(true)}>Birleştir</button>
      {open && (
        <Drawer title="Vaka birleştir" subtitle={`#${item.id} ${item.title}`} onClose={() => setOpen(false)}>
          <form className="wb-form" onSubmit={submit(() => merge.mutate())}>
            <ErrorNotice error={merge.error ?? cases.error} />
            <p className="muted">Seçtiğiniz vakanın uyarıları, notları, görevleri ve delilleri bu vakaya taşınır; o vaka kapatılır.</p>
            {cases.data && others.length === 0 ? (
              <Empty title="Birleştirilecek başka açık vaka yok" />
            ) : (
              <label className="field">
                <span className="field-label">Taşınacak vaka</span>
                <select className="select" required value={source} onChange={(event) => setSource(event.target.value)}>
                  <option value="">Seçin</option>
                  {others.map((other) => (
                    <option key={other.id} value={other.id}>#{other.id} {other.title}</option>
                  ))}
                </select>
              </label>
            )}
            <div className="wb-actions">
              <button className="btn" type="button" onClick={() => setOpen(false)}>Vazgeç</button>
              <button className="btn primary" type="submit" disabled={!source || merge.isPending}>Birleştir</button>
            </div>
          </form>
        </Drawer>
      )}
    </>
  );
}

const REVIEW_FIELDS = [
  ["root_cause", "Kök neden", "Olayı mümkün kılan neydi?"],
  ["impact", "Etkisi", "Hangi sistemler, veriler ve kişiler etkilendi?"],
  ["went_well", "İyi giden", "Hangi adımlar işe yaradı?"],
  ["improve", "İyileştirilecek", "Yinelenmemesi için ne değişecek, kim yapacak?"],
] as const;

export function CaseReview({ item }: { item: CaseDetail }) {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const saved = item.review;
  const [form, setForm] = useState({
    root_cause: saved?.root_cause ?? "", impact: saved?.impact ?? "", went_well: saved?.went_well ?? "", improve: saved?.improve ?? "",
  });
  const [editing, setEditing] = useState(false);
  const save = useMutation({
    mutationFn: () => teamApi.saveReview(item.id, form),
    onSuccess: async () => {
      setEditing(false);
      await client.invalidateQueries({ queryKey: ["cases"] });
    },
  });
  if (!saved && (item.status !== "closed" || !isAdmin)) return null;
  return (
    <Card
      title="Olay Sonrası Değerlendirme"
      note={saved ? `${saved.updated_by} · ${formatDateTime(saved.updated_at)}` : "Benzer bir olayın yinelenmemesi için öğrenilenler"}
      className={saved ? "" : "no-print"}
      actions={
        isAdmin && item.status === "closed" && !editing && (
          <button className="btn small no-print" onClick={() => setEditing(true)}>{saved ? "Düzenle" : "Değerlendirme yaz"}</button>
        )
      }
    >
      {editing ? (
        <form className="wb-form" onSubmit={submit(() => save.mutate())}>
          <ErrorNotice error={save.error} />
          {REVIEW_FIELDS.map(([key, label, hint]) => (
            <label key={key} className="field">
              <span className="field-label">{label}</span>
              <textarea className="input" rows={2} maxLength={4000} placeholder={hint} value={form[key]} onChange={(event) => setForm({ ...form, [key]: event.target.value })} />
            </label>
          ))}
          <div className="wb-actions">
            <button className="btn" type="button" onClick={() => setEditing(false)}>Vazgeç</button>
            <button className="btn primary" type="submit" disabled={save.isPending || !Object.values(form).some((text) => text.trim())}>Kaydet</button>
          </div>
        </form>
      ) : saved ? (
        <dl className="dl">
          {REVIEW_FIELDS.filter(([key]) => saved[key]).map(([key, label]) => (
            <div key={key} style={{ display: "contents" }}>
              <dt>{label}</dt>
              <dd className="wb-prose" style={{ marginBottom: 0 }}>{saved[key]}</dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="muted">Bu vaka için henüz değerlendirme yazılmadı.</p>
      )}
    </Card>
  );
}

// Computers ----------------------------------------------------------------------------------------------------------------

export function HostNotes({ hostId }: { hostId: string }) {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const [text, setText] = useState("");
  const notes = useQuery({ queryKey: ["host", hostId, "notes"], queryFn: () => teamApi.notes(hostId) });
  const refresh = () => client.invalidateQueries({ queryKey: ["host", hostId, "notes"] });
  const add = useMutation({
    mutationFn: () => teamApi.addNote(hostId, text),
    onSuccess: () => {
      setText("");
      return refresh();
    },
  });
  const remove = useMutation({ mutationFn: (id: number) => teamApi.deleteNote(hostId, id), onSettled: refresh });
  return (
    <Card title="Bilgisayar Günlüğü" note="Donanım değişikliği, kurulum, arıza: bu bilgisayarla ilgili bilinmesi gerekenler">
      <ErrorNotice error={notes.error ?? add.error ?? remove.error} />
      {notes.data?.length === 0 && <Empty title="Henüz not yok" />}
      {!!notes.data?.length && (
        <ul className="wb-notes">
          {notes.data.map((note) => (
            <li key={note.id}>
              <div className="row-between">
                <span className="cell-sub">{note.username} · {formatDateTime(note.ts)}</span>
                {isAdmin && (
                  <button className="btn icon small" aria-label="Notu sil" disabled={remove.isPending} onClick={() => window.confirm("Not silinsin mi?") && remove.mutate(note.id)}>
                    <Trash2 size={13} />
                  </button>
                )}
              </div>
              <div className="wb-prose" style={{ marginBottom: 0 }}>{note.text}</div>
            </li>
          ))}
        </ul>
      )}
      {isAdmin && (
        <form className="wb-form" onSubmit={submit(() => add.mutate())}>
          <textarea className="input" rows={3} maxLength={2000} aria-label="Yeni bilgisayar notu" placeholder="Örneğin: disk değiştirildi" value={text} onChange={(event) => setText(event.target.value)} />
          <div className="wb-actions">
            <button className="btn" type="submit" disabled={add.isPending || !text.trim()}>Not ekle</button>
          </div>
        </form>
      )}
    </Card>
  );
}

const HOURLY: { value: HourlyMetric; label: string; format: (value: number) => string }[] = [
  { value: "cpu", label: "İşlemci", format: (value) => formatPercent(value) },
  { value: "mem", label: "Bellek", format: (value) => formatPercent(value) },
  { value: "recv", label: "Gelen", format: (value) => formatRate(value) },
  { value: "sent", label: "Giden", format: (value) => formatRate(value) },
  { value: "processes", label: "Süreç", format: (value) => formatNumber(value) },
];

export function UsualDay({ hostId }: { hostId: string }) {
  const [metric, setMetric] = useState<HourlyMetric>("cpu");
  const hourly = useQuery({ queryKey: ["host", hostId, "hourly", metric], queryFn: () => teamApi.hourly(hostId, metric), refetchInterval: 300_000 });
  const chosen = HOURLY.find((item) => item.value === metric) ?? HOURLY[0];
  const midnight = new Date().setHours(0, 0, 0, 0);
  const points = (hourly.data?.hours ?? []).map((row) => ({ t: midnight + row.hour * 3_600_000, today: row.today, usual: row.usual, high: row.high }));
  return (
    <Card
      title="Olağan Gün"
      note={hourly.data ? `Önceki ${hourly.data.days} günün saatlik ortalaması ile bugün` : undefined}
      actions={<Segmented value={metric} onChange={setMetric} options={HOURLY.map(({ value, label }) => ({ value, label }))} />}
    >
      <ErrorNotice error={hourly.error} />
      {hourly.data?.days === 0 ? (
        <Empty title="Karşılaştırılacak gün yok">Bilgisayar en az bir gün izlendiğinde olağan değerler burada görünür.</Empty>
      ) : (
        <TimeChart
          points={points}
          series={[
            { key: "today", label: "Bugün", color: "var(--series-1)" },
            { key: "usual", label: "Olağan", color: "var(--series-2)" },
            { key: "high", label: "Olağan üst sınır (%95)", color: "var(--neutral)" },
          ]}
          format={chosen.format}
          max={metric === "cpu" || metric === "mem" ? 100 : undefined}
          bytes={metric === "recv" || metric === "sent"}
        />
      )}
    </Card>
  );
}

// Rota, weekly report, time zone, banner -----------------------------------------------------------------------------------------

function OncallForm({ data }: { data: Oncall }) {
  const client = useQueryClient();
  const [form, setForm] = useState<OncallRules>(data.settings);
  const users = useQuery({ queryKey: ["users"], queryFn: listUsers });
  const save = useMutation({ mutationFn: () => teamApi.saveOncall(form), onSuccess: (value) => client.setQueryData(["oncall"], value) });
  const free = (users.data ?? []).filter((user) => user.role === "admin" && !form.members.includes(user.username));
  return (
    <form className="stack no-print" onSubmit={submit(() => save.mutate())}>
      <ErrorNotice error={save.error ?? users.error} />
      {save.isSuccess && <div className="notice success">Nöbet çizelgesi kaydedildi.</div>}
      <label className="row">
        <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Yeni uyarıları nöbetçiye ata
      </label>
      <div className="wb-chips">
        {form.members.map((name, index) => (
          <span key={name} className="badge">
            {index + 1}. {name}
            <button type="button" className="wb-chip-remove" aria-label={`${name} hesabını çıkar`} onClick={() => setForm({ ...form, members: form.members.filter((item) => item !== name) })}>
              <X size={12} />
            </button>
          </span>
        ))}
        {free.length > 0 && (
          <select className="select" value="" aria-label="Nöbetçi ekle" onChange={(event) => setForm({ ...form, members: [...form.members, event.target.value] })}>
            <option value="">Yönetici ekle</option>
            {free.map((user) => (
              <option key={user.id} value={user.username}>{user.username}</option>
            ))}
          </select>
        )}
      </div>
      <div className="gv-inline">
        <label className="field">
          <span className="field-label">İlk nöbet günü</span>
          <input className="input" type="date" required value={form.start} onChange={(event) => setForm({ ...form, start: event.target.value })} />
        </label>
        <label className="field">
          <span className="field-label">Nöbet süresi (gün)</span>
          <input className="input" type="number" min={1} max={28} required value={form.days || ""} onChange={(event) => setForm({ ...form, days: Number(event.target.value) })} />
        </label>
        <label className="field">
          <span className="field-label">Devir saati ({zoneText(form.utc_offset)})</span>
          <input className="input" type="time" required value={minuteToClock(form.minute)} onChange={(event) => event.target.value && setForm({ ...form, minute: clockToMinute(event.target.value), utc_offset: LOCAL_OFFSET })} />
        </label>
        <label className="field">
          <span className="field-label">En düşük önem</span>
          <select className="select" value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value as OncallRules["severity"] })}>
            {(["critical", "high", "medium", "low"] as const).map((value) => (
              <option key={value} value={value}>{SEVERITY_LABEL[value]}</option>
            ))}
          </select>
        </label>
        <button className="btn primary" type="submit" disabled={save.isPending}>Kaydet</button>
      </div>
    </form>
  );
}

export function OncallCard() {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState(false);
  const oncall = useQuery({ queryKey: ["oncall"], queryFn: teamApi.oncall, refetchInterval: 60_000 });
  const data = oncall.data;
  return (
    <Card
      title="Nöbet Çizelgesi"
      note={data?.on_duty ? `Şu anki nöbetçi: ${data.on_duty}` : "Nöbetçi tanımlı değil"}
      actions={isAdmin && <button className="btn small no-print" onClick={() => setEditing(!editing)}>{editing ? "Gizle" : "Düzenle"}</button>}
    >
      <div className="stack">
        <ErrorNotice error={oncall.error} />
        {!!data?.schedule.length && (
          <ol className="tm-turns">
            {data.schedule.map((turn) => (
              <li key={turn.start} className={turn.current ? "current" : ""}>
                <b>{turn.username}</b>
                <span className="cell-sub">{formatDate(turn.start)} - {formatDate(turn.end)}</span>
              </li>
            ))}
          </ol>
        )}
        {data && !data.schedule.length && !editing && <p className="muted">Çizelge açıldığında ciddi uyarılar kendiliğinden nöbetçiye atanır.</p>}
        {editing && data && <OncallForm data={data} />}
      </div>
    </Card>
  );
}

function WeeklyForm({ saved, text, isAdmin }: { saved: WeeklyRules; text: string; isAdmin: boolean }) {
  const [form, setForm] = useState(saved);
  const save = useMutation({ mutationFn: () => teamApi.saveWeekly(form) });
  return (
    <Card title="Haftalık Rapor" note="Yönetici özetinin son yedi günü haftada bir tanımlı kanallara gönderilir">
      <form className="stack" onSubmit={submit(() => save.mutate())}>
        <ErrorNotice error={save.error} />
        {save.isSuccess && <div className="notice success">Haftalık rapor ayarı kaydedildi.</div>}
        <div className="gv-inline">
          <label className="row" style={{ height: 34 }}>
            <input type="checkbox" disabled={!isAdmin} checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Gönder
          </label>
          <label className="field">
            <span className="field-label">Gün</span>
            <select className="select" disabled={!isAdmin} value={form.weekday} onChange={(event) => setForm({ ...form, weekday: Number(event.target.value) })}>
              {WEEKDAYS.map((label, index) => (
                <option key={label} value={index + 1}>{label}</option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">Saat ({zoneText(form.utc_offset)})</span>
            <input className="input" type="time" required disabled={!isAdmin} value={minuteToClock(form.minute)} onChange={(event) => event.target.value && setForm({ ...form, minute: clockToMinute(event.target.value), utc_offset: LOCAL_OFFSET })} />
          </label>
          {isAdmin && <button className="btn" type="submit" disabled={save.isPending}>Kaydet</button>}
        </div>
        <div className="code-block gv-pre">{text}</div>
      </form>
    </Card>
  );
}

export function WeeklyCard({ isAdmin }: { isAdmin: boolean }) {
  const weekly = useQuery({ queryKey: ["weekly"], queryFn: teamApi.weekly });
  if (!weekly.data) return weekly.error ? <ErrorNotice error={weekly.error} /> : <Loading />;
  return <WeeklyForm saved={weekly.data.settings} text={weekly.data.text} isAdmin={isAdmin} />;
}

function ZoneForm({ name, names, now, isAdmin }: { name: string; names: string[]; now: string | null; isAdmin: boolean }) {
  const client = useQueryClient();
  const [value, setValue] = useState(name);
  const save = useMutation({
    mutationFn: () => teamApi.saveZone(value),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["timezone"] });
      client.invalidateQueries({ queryKey: ["system"] });
    },
  });
  const own = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <form className="stack" onSubmit={submit(() => save.mutate())}>
      <ErrorNotice error={save.error} />
      {save.isSuccess && <div className="notice success">Saat dilimi kaydedildi.</div>}
      <div className="gv-inline">
        <label className="field" style={{ minWidth: 260 }}>
          <span className="field-label">Saat dilimi</span>
          <select className="select" disabled={!isAdmin} value={value} onChange={(event) => setValue(event.target.value)}>
            <option value="">Kaydedenin saat farkı (yaz saati izlenmez)</option>
            {names.map((item) => (
              <option key={item} value={item}>{item}</option>
            ))}
          </select>
        </label>
        {isAdmin && value !== own && names.includes(own) && (
          <button className="btn" type="button" onClick={() => setValue(own)}>{own} seç</button>
        )}
        {isAdmin && <button className="btn primary" type="submit" disabled={save.isPending}>Kaydet</button>}
      </div>
      <div className="field-hint">
        Sessiz saatler, bakım planları, özetler, nöbet ve günlük bakım bu saatle çalışır; yaz saati geçişleri kendiliğinden izlenir.
        {now && ` Bu dilimde saat ${now.slice(11, 16)}.`}
      </div>
    </form>
  );
}

export function ZoneCard({ isAdmin }: { isAdmin: boolean }) {
  const zone = useQuery({ queryKey: ["timezone"], queryFn: teamApi.zone });
  return (
    <Card title="Saat Dilimi">
      {zone.data ? <ZoneForm key={zone.data.name} {...zone.data} isAdmin={isAdmin} /> : zone.error ? <ErrorNotice error={zone.error} /> : <Loading />}
    </Card>
  );
}

/** The line everyone sees at the top of every page. */
export function AnnouncementBar() {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const [hidden, setHidden] = useState("");
  const banner = useQuery({ queryKey: ["announcement"], queryFn: teamApi.announcement, refetchInterval: 60_000 });
  const clear = useMutation({
    mutationFn: () => teamApi.saveAnnouncement({ text: "", tone: "info", hours: 0 }),
    onSuccess: (value) => client.setQueryData(["announcement"], value),
  });
  const data = banner.data;
  if (!data || hidden === data.ts) return null;
  return (
    <div className={`tm-banner ${data.tone} no-print`} role="status">
      <Megaphone size={16} />
      <span className="wb-grow">{data.text}</span>
      <span className="cell-sub">{data.by} · {formatRelative(data.ts)}</span>
      {isAdmin && <button className="btn small" disabled={clear.isPending} onClick={() => clear.mutate()}>Kaldır</button>}
      <button className="btn icon small" aria-label="Duyuruyu gizle" onClick={() => setHidden(data.ts)}><X size={13} /></button>
    </div>
  );
}

export function AnnouncementCard() {
  const client = useQueryClient();
  const [form, setForm] = useState<{ text: string; tone: Announcement["tone"]; hours: number }>({ text: "", tone: "info", hours: 24 });
  const save = useMutation({
    mutationFn: () => teamApi.saveAnnouncement(form),
    onSuccess: (value) => {
      setForm({ ...form, text: "" });
      client.setQueryData(["announcement"], value);
    },
  });
  return (
    <Card title="Duyuru" note="Tüm kullanıcıların her sayfada göreceği tek satır">
      <form className="stack" onSubmit={submit(() => save.mutate())}>
        <ErrorNotice error={save.error} />
        {save.isSuccess && <div className="notice success">Duyuru yayımlandı.</div>}
        <label className="field">
          <span className="field-label">Metin</span>
          <input className="input" required maxLength={300} placeholder="Bu akşam 22.00'de ağ bakımı yapılacak" value={form.text} onChange={(event) => setForm({ ...form, text: event.target.value })} />
        </label>
        <div className="gv-inline">
          <label className="field">
            <span className="field-label">Tür</span>
            <select className="select" value={form.tone} onChange={(event) => setForm({ ...form, tone: event.target.value as Announcement["tone"] })}>
              <option value="info">Bilgi</option>
              <option value="warning">Uyarı</option>
            </select>
          </label>
          <label className="field">
            <span className="field-label">Süre</span>
            <select className="select" value={form.hours} onChange={(event) => setForm({ ...form, hours: Number(event.target.value) })}>
              <option value={4}>4 saat</option>
              <option value={24}>1 gün</option>
              <option value={168}>7 gün</option>
              <option value={0}>Kaldırılana kadar</option>
            </select>
          </label>
          <button className="btn primary" type="submit" disabled={save.isPending || !form.text.trim()}>Yayımla</button>
        </div>
      </form>
    </Card>
  );
}

