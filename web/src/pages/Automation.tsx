import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FlaskConical, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";
import { Card, Drawer, Empty, ErrorNotice, Loading, PageHeader, Pagination, Segmented, SeverityBadge, Stat } from "../components/ui";
import { DownloadButton } from "../components/Assurance";
import { assuranceApi } from "../lib/assuranceApi";
import { useAuth } from "../lib/auth";
import { CATEGORY_LABEL, categoryLabel, formatDateTime, formatNumber, SEVERITY_LABEL } from "../lib/format";
import {
  clockToMinute,
  DAY_SHORT,
  INDICATOR_LABEL,
  minutesText,
  minuteToClock,
  planText,
  SCAN_SOURCE_LABEL,
  zoneText,
} from "../lib/governance";
import { governanceApi, type CustomRule, type Plan, type PlanInput, type RuleInput } from "../lib/governanceApi";
import { workbenchApi, type CaseSeverity } from "../lib/workbenchApi";
import { NUMERIC_FIELDS } from "./thresholdFields";
import "./Governance.css";

const TABS = [
  { value: "rules", label: "Özel Kurallar" },
  { value: "indicators", label: "Gösterge Listesi" },
  { value: "profiles", label: "Eşik Profilleri" },
  { value: "plans", label: "Bakım Planı" },
] as const;
type Tab = (typeof TABS)[number]["value"];

const SEVERITIES: CaseSeverity[] = ["critical", "high", "medium", "low"];
const LOCAL_OFFSET = -new Date().getTimezoneOffset();
const EVENT_CATEGORIES = Object.keys(CATEGORY_LABEL).filter((key) => !["alert", "custom", "performance", "anomaly", "process"].includes(key));

/** A change on this page; every list of it is read again afterwards. */
function useChange<T, R>(run: (value: T) => Promise<R>, done?: () => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: async () => {
      await Promise.all([["automation"], ["host"], ["hosts"], ["rules"]].map((queryKey) => client.invalidateQueries({ queryKey })));
      done?.();
    },
  });
}

function SeveritySelect({ value, onChange }: { value: CaseSeverity; onChange: (value: CaseSeverity) => void }) {
  return (
    <label className="field">
      <span className="field-label">Önem</span>
      <select className="select" value={value} onChange={(event) => onChange(event.target.value as CaseSeverity)}>
        {SEVERITIES.map((item) => (
          <option key={item} value={item}>
            {SEVERITY_LABEL[item]}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Tag of the computers something applies to, chosen among the tags in use. */
function TagSelect({ value, onChange, all }: { value: string; onChange: (value: string) => void; all?: string }) {
  const tags = useQuery({ queryKey: ["workbench", "tags"], queryFn: workbenchApi.tags });
  const known = tags.data?.tags.map((item) => item.tag) ?? [];
  const options = value && !known.includes(value) ? [value, ...known] : known;
  return (
    <label className="field">
      <span className="field-label">Bilgisayarlar</span>
      <select className="select" value={value} required={!all} onChange={(event) => onChange(event.target.value)}>
        <option value="">{all ?? "Etiket seçin"}</option>
        {options.map((tag) => (
          <option key={tag} value={tag}>
            {tag} etiketi
          </option>
        ))}
      </select>
      <span className="field-hint">Etiketler bilgisayar listesinde verilir.</span>
    </label>
  );
}

// Custom rules -----------------------------------------------------------------------

const NEW_RULE: RuleInput = {
  name: "", description: "", severity: "medium", category: "", contains: "", username: "", tag: "",
  threshold: 1, window_minutes: 10, enabled: true,
};

function conditionText(rule: RuleInput): string {
  const parts = [
    rule.category && `${categoryLabel(rule.category)} kaydı`,
    rule.contains && `"${rule.contains}" geçen`,
    rule.username && `kullanıcı ${rule.username}`,
    rule.tag && `etiket ${rule.tag}`,
  ].filter(Boolean);
  const often = rule.threshold > 1 ? `${minutesText(rule.window_minutes)} içinde ${rule.threshold} kez` : "her kayıtta";
  return `${parts.join(", ")} · ${often}`;
}

function RuleDrawer({ rule, onClose }: { rule: CustomRule | null; onClose: () => void }) {
  const [form, setForm] = useState<RuleInput>(() =>
    rule ? (Object.fromEntries(Object.keys(NEW_RULE).map((key) => [key, rule[key as keyof RuleInput]])) as unknown as RuleInput) : NEW_RULE,
  );
  const [days, setDays] = useState(7);
  const save = useChange((body: RuleInput) => governanceApi.saveRule(rule?.id ?? null, body), onClose);
  const preview = useMutation({ mutationFn: () => governanceApi.previewRule(form, days) });
  const set = <K extends keyof RuleInput>(key: K, value: RuleInput[K]) => {
    setForm({ ...form, [key]: value });
    preview.reset();
  };
  const usable = Boolean(form.category || form.contains.trim() || form.username.trim());
  const result = preview.data;

  return (
    <Drawer
      title={rule ? "Kuralı Düzenle" : "Yeni Kural"}
      subtitle="Gelen olay kayıtları bu koşullarla karşılaştırılır"
      onClose={onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="rule-form" disabled={save.isPending || !usable}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="rule-form"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate(form);
        }}
      >
        <ErrorNotice error={save.error} />
        <label className="field">
          <span className="field-label">Ad</span>
          <input className="input" required minLength={3} maxLength={120} value={form.name} onChange={(event) => set("name", event.target.value)} />
          <span className="field-hint">Uyarının başlığı olur.</span>
        </label>
        <label className="field">
          <span className="field-label">Açıklama</span>
          <textarea className="input" rows={2} maxLength={500} value={form.description} onChange={(event) => set("description", event.target.value)} />
        </label>
        <div className="grid cols-2">
          <SeveritySelect value={form.severity} onChange={(value) => set("severity", value)} />
          <label className="field">
            <span className="field-label">Olay türü</span>
            <select className="select" value={form.category} onChange={(event) => set("category", event.target.value)}>
              <option value="">Tüm türler</option>
              {EVENT_CATEGORIES.map((key) => (
                <option key={key} value={key}>
                  {CATEGORY_LABEL[key]}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">Metinde geçen ifade</span>
            <input className="input" maxLength={200} value={form.contains} onChange={(event) => set("contains", event.target.value)} />
          </label>
          <label className="field">
            <span className="field-label">Kullanıcı</span>
            <input className="input" maxLength={128} value={form.username} onChange={(event) => set("username", event.target.value)} />
          </label>
          <label className="field">
            <span className="field-label">Kaç kayıt</span>
            <input className="input" type="number" min={1} max={1000} required value={form.threshold} onChange={(event) => set("threshold", Number(event.target.value))} />
          </label>
          <label className="field">
            <span className="field-label">Süre (dakika)</span>
            <input className="input" type="number" min={1} max={1440} required value={form.window_minutes} onChange={(event) => set("window_minutes", Number(event.target.value))} />
          </label>
        </div>
        <TagSelect value={form.tag} onChange={(value) => set("tag", value)} all="Tüm bilgisayarlar" />
        <label className="row">
          <input type="checkbox" checked={form.enabled} onChange={(event) => set("enabled", event.target.checked)} /> Kural etkin
        </label>
      </form>

      <div className="section-title">Geçmişte Dene</div>
      <div className="row" style={{ flexWrap: "wrap" }}>
        <Segmented
          value={days}
          options={[1, 7, 30].map((value) => ({ value, label: `Son ${value} gün` }))}
          onChange={(value) => {
            setDays(value);
            preview.reset();
          }}
        />
        <button className="btn" type="button" disabled={!usable || form.name.trim().length < 3 || preview.isPending} onClick={() => preview.mutate()}>
          <FlaskConical size={14} /> Dene
        </button>
      </div>
      <p className="field-hint" style={{ marginTop: 6 }}>
        Kayıtlı olaylar üzerinde çalışır; uyarı açmaz.
      </p>
      <ErrorNotice error={preview.error} />
      {result && (
        <div className="stack" style={{ marginTop: 12, gap: 10 }}>
          <div className="notice">
            {result.events === 0
              ? `Son ${result.days} günde bu koşullara uyan olay yok.`
              : `Son ${result.days} günde ${formatNumber(result.events)}${result.truncated ? "+" : ""} olay eşleşti; kural ${formatNumber(result.alerts)} uyarı açardı.`}
          </div>
          {result.hosts.slice(0, 5).map((host) => (
            <div className="row-between" key={host.host_id}>
              <span>{host.name}</span>
              <span className="num muted">
                {formatNumber(host.events)} olay, {formatNumber(host.alerts)} uyarı
              </span>
            </div>
          ))}
          {result.samples.length > 0 && (
            <ul className="mini-timeline">
              {result.samples.map((sample, index) => (
                <li key={index}>
                  <span className="num">{formatDateTime(sample.ts)}</span>
                  <span className="truncate">{sample.message}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Drawer>
  );
}

function RulesTab() {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState<CustomRule | "new" | null>(null);
  const rules = useQuery({ queryKey: ["automation", "rules"], queryFn: governanceApi.rules, refetchInterval: 60_000 });
  const remove = useChange(governanceApi.deleteRule);
  return (
    <Card
      title="Kuruma Özel Kurallar"
      note="Hazır kuralların yanında, kendi olay kayıtlarınıza bakan kurallar"
      flush
      actions={
        isAdmin && (
          <button className="btn small primary" onClick={() => setEditing("new")}>
            <Plus size={14} /> Yeni Kural
          </button>
        )
      }
    >
      <ErrorNotice error={rules.error ?? remove.error} />
      {rules.isLoading ? (
        <Loading />
      ) : !rules.data?.length ? (
        !rules.error && <Empty title="Özel kural yok">Örneğin mesai dışı bir hesabın oturum kayıtları için kural yazılabilir.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kural</th>
                <th>Önem</th>
                <th>Durum</th>
                <th className="right">Etkin uyarı</th>
                <th className="right">Son 30 gün</th>
                {isAdmin && <th aria-label="İşlemler" />}
              </tr>
            </thead>
            <tbody>
              {rules.data.map((rule) => (
                <tr key={rule.id} className={isAdmin ? "clickable" : ""} onClick={() => isAdmin && setEditing(rule)}>
                  <td>
                    <div className="cell-title">{rule.name}</div>
                    <div className="cell-sub">{conditionText(rule)}</div>
                  </td>
                  <td>
                    <SeverityBadge severity={rule.severity} />
                  </td>
                  <td>
                    <span className="badge">
                      <span className={`dot ${rule.enabled ? "good" : "info"}`} />
                      {rule.enabled ? "Etkin" : "Kapalı"}
                    </span>
                  </td>
                  <td className="right num">{formatNumber(rule.active_alerts)}</td>
                  <td className="right num">{formatNumber(rule.alerts_30d)}</td>
                  {isAdmin && (
                    <td className="right" onClick={(event) => event.stopPropagation()}>
                      <button
                        className="btn small icon danger"
                        aria-label={`${rule.name} kuralını sil`}
                        disabled={remove.isPending}
                        onClick={() => window.confirm(`${rule.name} kuralı silinsin mi?`) && remove.mutate(rule.id)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && <RuleDrawer rule={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </Card>
  );
}

// Indicators -----------------------------------------------------------------------------

const EXAMPLE = "203.0.113.45, komuta sunucusu\n198.51.100.0/24\nsüreç: kotu-arac.exe\nhesap: eski.personel";

function ImportCard() {
  const [text, setText] = useState("");
  const [severity, setSeverity] = useState<CaseSeverity>("high");
  const [days, setDays] = useState("90");
  const add = useChange(
    () => governanceApi.importIndicators({ text, severity, days: days ? Number(days) : null }),
    () => setText(""),
  );
  const result = add.data;
  return (
    <Card title="Gösterge Ekle" note="Her satıra bir değer">
      <form
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          add.mutate(undefined);
        }}
      >
        <ErrorNotice error={add.error} />
        <textarea className="input mono" rows={7} required value={text} placeholder={EXAMPLE} aria-label="Göstergeler" onChange={(event) => setText(event.target.value)} />
        <span className="field-hint">
          Adresler, ağlar ve SHA-256 özetleri kendiliğinden tanınır. Süreç ve hesap adlarının başına süreç: veya hesap: yazılır. Virgülden sonrası
          not olarak saklanır.
        </span>
        <div className="grid cols-2">
          <SeveritySelect value={severity} onChange={setSeverity} />
          <label className="field">
            <span className="field-label">Geçerlilik</span>
            <select className="select" value={days} onChange={(event) => setDays(event.target.value)}>
              <option value="7">7 gün</option>
              <option value="30">30 gün</option>
              <option value="90">90 gün</option>
              <option value="">Süresiz</option>
            </select>
          </label>
        </div>
        <button className="btn primary" type="submit" disabled={add.isPending || !text.trim()}>
          Listeye Ekle
        </button>
        {result && (
          <div className={`notice ${result.rejected_count ? "" : "success"}`}>
            {result.added} gösterge eklendi, {result.existing} tanesi zaten vardı.
            {result.rejected_count > 0 && ` ${result.rejected_count} satır anlaşılamadı:`}
            {result.rejected.slice(0, 5).map((item) => (
              <div key={item.line} className="cell-sub">
                {item.line}. satır: {item.text}
              </div>
            ))}
          </div>
        )}
      </form>
    </Card>
  );
}

function ScanCard() {
  const [days, setDays] = useState(7);
  const scan = useMutation({ mutationFn: () => governanceApi.scan(days) });
  const result = scan.data;
  return (
    <Card
      title="Geriye Dönük Tarama"
      note="Saklanan bağlantı, süreç, oturum ve olay kayıtlarında göstergeler aranır"
      flush={Boolean(result?.hits.length)}
      actions={
        <div className="row">
          <Segmented value={days} options={[1, 7, 30, 90].map((value) => ({ value, label: `${value} gün` }))} onChange={setDays} />
          <button className="btn primary small" disabled={scan.isPending} onClick={() => scan.mutate()}>
            {scan.isPending ? "Taranıyor" : "Tara"}
          </button>
        </div>
      }
    >
      <ErrorNotice error={scan.error} />
      {!result ? (
        <p className="muted">Yeni bir gösterge eklediğinizde, daha önce görülüp görülmediğini buradan öğrenebilirsiniz.</p>
      ) : result.hits.length === 0 ? (
        <Empty title="Eşleşme yok">
          {formatNumber(result.indicators)} gösterge son {result.days} günün kayıtlarında arandı.
        </Empty>
      ) : (
        <>
          <div className="wb-note">
            {formatNumber(result.indicators)} göstergeden {formatNumber(result.matched)} tanesi {formatNumber(result.hosts)} bilgisayarda görüldü.
            {result.truncated && " Sonuç çok geniş olduğu için bir bölümü gösteriliyor."}
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Gösterge</th>
                  <th>Bilgisayar</th>
                  <th>Kaynak</th>
                  <th className="right">Adet</th>
                  <th>Son görülme</th>
                </tr>
              </thead>
              <tbody>
                {result.hits.map((hit) => (
                  <tr key={`${hit.indicator_id} ${hit.host_id} ${hit.source}`}>
                    <td>
                      <div className="mono">{hit.value}</div>
                      <div className="cell-sub">{INDICATOR_LABEL[hit.kind]}</div>
                    </td>
                    <td>
                      <Link to={`/hosts/${hit.host_id}`}>{hit.name}</Link>
                    </td>
                    <td>{SCAN_SOURCE_LABEL[hit.source] ?? hit.source}</td>
                    <td className="right num">{formatNumber(hit.count)}</td>
                    <td className="num">{formatDateTime(hit.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Card>
  );
}

const PAGE = 25;

function IndicatorsTab() {
  const { isAdmin } = useAuth();
  const [kind, setKind] = useState("");
  const [term, setTerm] = useState("");
  const [offset, setOffset] = useState(0);
  const list = useQuery({
    queryKey: ["automation", "indicators", kind, term, offset],
    queryFn: () => governanceApi.indicators({ kind, q: term, limit: PAGE, offset }),
    placeholderData: (previous) => previous,
  });
  const remove = useChange(governanceApi.deleteIndicator);
  return (
    <div className={isAdmin ? "grid split" : "stack"}>
      <div className="stack">
        <Card
          title="Gösterge Listesi"
          note="Canlı bağlantı, süreç, oturum ve olaylar bu değerlerle karşılaştırılır; eşleşme uyarı açar"
          actions={
            isAdmin && (
              <div className="row">
                <DownloadButton run={() => assuranceApi.indicators("csv")}>CSV</DownloadButton>
                <DownloadButton title="Yürürlükteki göstergeler, STIX 2.1" run={() => assuranceApi.indicators("stix")}>
                  STIX
                </DownloadButton>
              </div>
            )
          }
          flush
        >
          <div className="toolbar">
            <select
              className="select"
              value={kind}
              aria-label="Gösterge türü"
              onChange={(event) => {
                setKind(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">Tüm türler</option>
              {Object.entries(INDICATOR_LABEL).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <input
              className="input"
              value={term}
              placeholder="Değer veya not ara"
              aria-label="Gösterge ara"
              onChange={(event) => {
                setTerm(event.target.value);
                setOffset(0);
              }}
            />
          </div>
          <ErrorNotice error={list.error ?? remove.error} />
          {list.isLoading ? (
            <Loading />
          ) : !list.data?.items.length ? (
            !list.error && <Empty title="Gösterge yok" />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Değer</th>
                    <th>Önem</th>
                    <th>Geçerlilik</th>
                    <th className="right">Uyarı</th>
                    {isAdmin && <th aria-label="İşlemler" />}
                  </tr>
                </thead>
                <tbody>
                  {list.data.items.map((item) => (
                    <tr key={item.id}>
                      <td className="wb-wrap">
                        <div className="mono">{item.value}</div>
                        <div className="cell-sub">
                          {INDICATOR_LABEL[item.kind]}
                          {item.note && ` · ${item.note}`}
                        </div>
                      </td>
                      <td>
                        <SeverityBadge severity={item.severity} />
                      </td>
                      <td className="num">{item.expired ? "Süresi doldu" : item.expires_at ? formatDateTime(item.expires_at) : "Süresiz"}</td>
                      <td className="right num">{formatNumber(item.alerts)}</td>
                      {isAdmin && (
                        <td className="right">
                          <button className="btn small icon danger" aria-label={`${item.value} göstergesini sil`} disabled={remove.isPending} onClick={() => remove.mutate(item.id)}>
                            <Trash2 size={14} />
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pagination total={list.data?.total ?? 0} limit={PAGE} offset={offset} onChange={setOffset} />
        </Card>
        <ScanCard />
      </div>
      {isAdmin && <ImportCard />}
    </div>
  );
}

// Threshold profiles -------------------------------------------------------------------------

const fieldLabel = (key: string) => NUMERIC_FIELDS.find((field) => field.key === key)?.label ?? key;

function ProfileDrawer(props: { tag: string; overrides: Record<string, number>; keys: string[]; general: Record<string, number>; onClose: () => void }) {
  const [tag, setTag] = useState(props.tag);
  const [form, setForm] = useState<Record<string, string>>(() =>
    Object.fromEntries(Object.entries(props.overrides).map(([key, value]) => [key, String(value)])),
  );
  const values = Object.fromEntries(Object.entries(form).filter(([, value]) => value.trim() !== "").map(([key, value]) => [key, Number(value)]));
  const save = useChange(() => governanceApi.saveProfile(tag, values), props.onClose);
  return (
    <Drawer
      title={props.tag ? `Profil: ${props.tag}` : "Yeni Profil"}
      subtitle="Boş bırakılan alanlarda genel değer geçerlidir"
      onClose={props.onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={props.onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="profile-form" disabled={save.isPending || !tag || Object.keys(values).length === 0}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="profile-form"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate(undefined);
        }}
      >
        <ErrorNotice error={save.error} />
        {!props.tag && <TagSelect value={tag} onChange={setTag} />}
        {props.keys.map((key) => (
          <label className="field" key={key}>
            <span className="field-label">{fieldLabel(key)}</span>
            <input
              className="input"
              type="number"
              step="any"
              min={0}
              value={form[key] ?? ""}
              placeholder={`Genel: ${props.general[key]}`}
              onChange={(event) => setForm({ ...form, [key]: event.target.value })}
            />
          </label>
        ))}
      </form>
    </Drawer>
  );
}

function ProfilesTab() {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState<{ tag: string; overrides: Record<string, number> } | null>(null);
  const query = useQuery({ queryKey: ["automation", "profiles"], queryFn: governanceApi.profiles });
  const remove = useChange(governanceApi.deleteProfile);
  const data = query.data;
  return (
    <Card
      title="Etikete Göre Eşikler"
      note="Sunucu, kasa veya geliştirici bilgisayarı gibi gruplara kendi eşiklerini verir. Birden çok profil uyarsa alfabetik ilk etiket geçerlidir."
      flush
      actions={
        isAdmin && (
          <button className="btn small primary" disabled={!data} onClick={() => setEditing({ tag: "", overrides: {} })}>
            <Plus size={14} /> Yeni Profil
          </button>
        )
      }
    >
      <ErrorNotice error={query.error ?? remove.error} />
      {query.isLoading ? (
        <Loading />
      ) : !data?.profiles.length ? (
        !query.error && <Empty title="Profil yok">Tüm bilgisayarlarda Ayarlar sayfasındaki genel eşikler geçerli.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Etiket</th>
                <th className="right">Bilgisayar</th>
                <th>Farklı eşikler</th>
                <th>Güncelleyen</th>
                {isAdmin && <th aria-label="İşlemler" />}
              </tr>
            </thead>
            <tbody>
              {data.profiles.map((profile) => (
                <tr key={profile.tag} className={isAdmin ? "clickable" : ""} onClick={() => isAdmin && setEditing(profile)}>
                  <td className="cell-title">{profile.tag}</td>
                  <td className="right num">{formatNumber(profile.hosts)}</td>
                  <td>
                    <div className="wb-chips">
                      {Object.entries(profile.overrides).map(([key, value]) => (
                        <span className="badge" key={key}>
                          {fieldLabel(key)} <b className="num">{value}</b>
                          <span className="muted num">({data.general[key]})</span>
                        </span>
                      ))}
                    </div>
                  </td>
                  <td>
                    {profile.updated_by}
                    <div className="cell-sub num">{formatDateTime(profile.updated_at)}</div>
                  </td>
                  {isAdmin && (
                    <td className="right" onClick={(event) => event.stopPropagation()}>
                      <button
                        className="btn small icon danger"
                        aria-label={`${profile.tag} profilini sil`}
                        disabled={remove.isPending}
                        onClick={() => window.confirm(`${profile.tag} profili silinsin mi?`) && remove.mutate(profile.tag)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && data && <ProfileDrawer {...editing} keys={data.keys} general={data.general} onClose={() => setEditing(null)} />}
    </Card>
  );
}

// Maintenance plans ------------------------------------------------------------------------------

const DURATIONS = [30, 60, 120, 180, 240, 360, 480, 720, 1440];

function PlanDrawer({ plan, onClose }: { plan: Plan | null; onClose: () => void }) {
  const [form, setForm] = useState<PlanInput>(() =>
    plan
      ? { name: plan.name, tag: plan.tag, days: plan.days, start_minute: plan.start_minute, duration_minutes: plan.duration_minutes, utc_offset: plan.utc_offset, enabled: plan.enabled }
      : { name: "", tag: "", days: [7], start_minute: 120, duration_minutes: 120, utc_offset: LOCAL_OFFSET, enabled: true },
  );
  const save = useChange(() => governanceApi.savePlan(plan?.id ?? null, form), onClose);
  const durations = DURATIONS.includes(form.duration_minutes) ? DURATIONS : [form.duration_minutes, ...DURATIONS];
  const toggle = (day: number) =>
    setForm({ ...form, days: form.days.includes(day) ? form.days.filter((item) => item !== day) : [...form.days, day] });
  return (
    <Drawer
      title={plan ? "Planı Düzenle" : "Yeni Bakım Planı"}
      onClose={onClose}
      footer={
        <>
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" form="plan-form" disabled={save.isPending || form.days.length === 0}>
            Kaydet
          </button>
        </>
      }
    >
      <form
        id="plan-form"
        className="stack"
        onSubmit={(event: FormEvent) => {
          event.preventDefault();
          save.mutate(undefined);
        }}
      >
        <ErrorNotice error={save.error} />
        <label className="field">
          <span className="field-label">Ad</span>
          <input className="input" required minLength={3} maxLength={120} value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
        </label>
        <TagSelect value={form.tag} onChange={(tag) => setForm({ ...form, tag })} all="Tüm bilgisayarlar" />
        <div className="field">
          <span className="field-label">Günler</span>
          <div className="gv-days">
            {DAY_SHORT.map((label, index) => (
              <button
                key={label}
                type="button"
                className={`btn small ${form.days.includes(index + 1) ? "on" : ""}`}
                aria-pressed={form.days.includes(index + 1)}
                onClick={() => toggle(index + 1)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className="grid cols-2">
          <label className="field">
            <span className="field-label">Başlangıç</span>
            <input
              className="input"
              type="time"
              required
              value={minuteToClock(form.start_minute)}
              onChange={(event) => event.target.value && setForm({ ...form, start_minute: clockToMinute(event.target.value) })}
            />
            <span className="field-hint">{zoneText(form.utc_offset)} saatiyle</span>
          </label>
          <label className="field">
            <span className="field-label">Süre</span>
            <select className="select" value={form.duration_minutes} onChange={(event) => setForm({ ...form, duration_minutes: Number(event.target.value) })}>
              {durations.map((value) => (
                <option key={value} value={value}>
                  {minutesText(value)}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label className="row">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Plan etkin
        </label>
        <p className="field-hint">Plan süresince bilgisayarlar uyarı üretmez; ölçüm ve olaylar kaydedilmeye devam eder.</p>
      </form>
    </Drawer>
  );
}

function PlansTab() {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState<Plan | "new" | null>(null);
  const plans = useQuery({ queryKey: ["automation", "plans"], queryFn: governanceApi.plans, refetchInterval: 60_000 });
  const remove = useChange(governanceApi.deletePlan);
  return (
    <Card
      title="Tekrarlayan Bakım"
      note="Her hafta aynı saatte yapılan yedekleme, yama ve tarama işleri için"
      flush
      actions={
        <div className="row">
          {plans.data?.some((plan) => plan.enabled) && (
            <DownloadButton title="Etkin planlar, iCalendar" run={assuranceApi.calendar}>
              Takvime aktar
            </DownloadButton>
          )}
          {isAdmin && (
            <button className="btn small primary" onClick={() => setEditing("new")}>
              <Plus size={14} /> Yeni Plan
            </button>
          )}
        </div>
      }
    >
      <ErrorNotice error={plans.error ?? remove.error} />
      {plans.isLoading ? (
        <Loading />
      ) : !plans.data?.length ? (
        !plans.error && <Empty title="Bakım planı yok">Tek seferlik bakım bilgisayarın kendi sayfasından başlatılır.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Plan</th>
                <th>Bilgisayarlar</th>
                <th>Durum</th>
                <th>Sonraki başlangıç</th>
                {isAdmin && <th aria-label="İşlemler" />}
              </tr>
            </thead>
            <tbody>
              {plans.data.map((plan) => (
                <tr key={plan.id} className={isAdmin ? "clickable" : ""} onClick={() => isAdmin && setEditing(plan)}>
                  <td>
                    <div className="cell-title">{plan.name}</div>
                    <div className="cell-sub">{planText(plan, LOCAL_OFFSET)}</div>
                  </td>
                  <td>
                    {plan.tag ? `${plan.tag} etiketi` : "Tümü"} <span className="muted num">({plan.hosts})</span>
                  </td>
                  <td>
                    <span className="badge">
                      <span className={`dot ${plan.active_until ? "medium" : plan.enabled ? "good" : "info"}`} />
                      {plan.active_until ? `Sürüyor, bitiş ${formatDateTime(plan.active_until)}` : plan.enabled ? "Bekliyor" : "Kapalı"}
                    </span>
                  </td>
                  <td className="num">{formatDateTime(plan.next_start)}</td>
                  {isAdmin && (
                    <td className="right" onClick={(event) => event.stopPropagation()}>
                      <button
                        className="btn small icon danger"
                        aria-label={`${plan.name} planını sil`}
                        disabled={remove.isPending}
                        onClick={() => window.confirm(`${plan.name} planı silinsin mi?`) && remove.mutate(plan.id)}
                      >
                        <Trash2 size={14} />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {editing && <PlanDrawer plan={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
    </Card>
  );
}

function Counters() {
  const rules = useQuery({ queryKey: ["automation", "rules"], queryFn: governanceApi.rules });
  const indicators = useQuery({
    queryKey: ["automation", "indicators", "", "", 0],
    queryFn: () => governanceApi.indicators({ kind: "", q: "", limit: PAGE, offset: 0 }),
  });
  const profiles = useQuery({ queryKey: ["automation", "profiles"], queryFn: governanceApi.profiles });
  const plans = useQuery({ queryKey: ["automation", "plans"], queryFn: governanceApi.plans });
  const running = plans.data?.filter((plan) => plan.active_until).length ?? 0;
  return (
    <div className="grid cols-4" style={{ marginBottom: 16 }}>
      <Stat label="Etkin özel kural" value={formatNumber(rules.data?.filter((rule) => rule.enabled).length)} />
      <Stat label="Gösterge" value={formatNumber(indicators.data?.total)} />
      <Stat label="Eşik profili" value={formatNumber(profiles.data?.profiles.length)} />
      <Stat label="Bakım planı" value={formatNumber(plans.data?.length)} foot={running ? `${running} tanesi şu anda sürüyor` : undefined} />
    </div>
  );
}

export function AutomationPage() {
  const linked = new URLSearchParams(useLocation().search).get("tab");
  const [tab, setTab] = useState<Tab>(TABS.find((item) => item.value === linked)?.value ?? "rules");
  return (
    <>
      <PageHeader title="Otomasyon" subtitle="Kuruma özel kurallar, gösterge listesi, eşik profilleri ve bakım planı" />
      <Counters />
      <div className="tabs" role="tablist">
        {TABS.map((item) => (
          <button key={item.value} role="tab" aria-selected={tab === item.value} className={`tab ${tab === item.value ? "active" : ""}`} onClick={() => setTab(item.value)}>
            {item.label}
          </button>
        ))}
      </div>
      {tab === "rules" && <RulesTab />}
      {tab === "indicators" && <IndicatorsTab />}
      {tab === "profiles" && <ProfilesTab />}
      {tab === "plans" && <PlansTab />}
    </>
  );
}
