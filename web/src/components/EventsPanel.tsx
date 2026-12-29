import { useQuery } from "@tanstack/react-query";
import { Download, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, query, type EventRow, type HostSummary, type Page } from "../lib/api";
import { categoryLabel, CATEGORY_LABEL, formatDateTime, SEVERITY_LABEL } from "../lib/format";
import type { SavedSearch } from "../lib/inspect";
import { SavedSearches } from "./SavedSearches";
import { Details, Drawer, Empty, ErrorNotice, Loading, Pagination, SeverityBadge } from "./ui";

const LIMIT = 50;
const RANGES = [
  { value: 1, label: "Son 1 saat" },
  { value: 24, label: "Son 24 saat" },
  { value: 168, label: "Son 7 gün" },
  { value: 0, label: "Tüm kayıtlar" },
];

/** Record kinds the agent writes into the details of a log record. */
const RECORD_KINDS = [
  { value: "auth_failure", label: "Başarısız oturum açma" },
  { value: "account_locked", label: "Hesap kilitlendi" },
  { value: "account_created", label: "Hesap oluşturuldu" },
  { value: "account_deleted", label: "Hesap silindi" },
  { value: "group_changed", label: "Grup üyeliği değişti" },
  { value: "privilege_use", label: "Yetki kullanıldı" },
  { value: "audit_cleared", label: "Denetim günlüğü temizlendi" },
  { value: "audit_policy_changed", label: "Denetim ilkesi değişti" },
  { value: "service_installed", label: "Servis kuruldu" },
];

/** The value as it stands 350 ms after its last change. */
function useSettled(value: string, onSettle: () => void): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setSettled(value);
      onSettle();
    }, 350);
    return () => window.clearTimeout(timer);
  }, [value]);
  return settled;
}

/** The first non-empty text among some detail fields of a record. */
function textDetail(details: Record<string, unknown> | null, keys: string[]): string {
  for (const key of keys) {
    const value = details?.[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return "";
}

export function EventsPanel({ hostId }: { hostId?: string }) {
  const [host, setHost] = useState("");
  const [category, setCategory] = useState(() => new URLSearchParams(window.location.search).get("category") ?? "");
  const [severity, setSeverity] = useState("");
  const [hours, setHours] = useState(24);
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const [userText, setUserText] = useState("");
  const [addressText, setAddressText] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<EventRow | null>(null);

  // A changed filter starts the list again at its first page once the typing has settled.
  const search = useSettled(text, () => setOffset(0));
  const userSearch = useSettled(userText, () => setOffset(0));
  const addressSearch = useSettled(addressText, () => setOffset(0));

  const hosts = useQuery({
    queryKey: ["hosts"],
    queryFn: () => api.get<HostSummary[]>("/hosts"),
    enabled: !hostId,
  });

  // Rounded to the minute so the query key stays stable between renders.
  const since = hours ? new Date(Math.floor(Date.now() / 60_000) * 60_000 - hours * 3_600_000).toISOString() : undefined;
  const filters = {
    host_id: hostId ?? host,
    category,
    severity,
    q: search,
    kind,
    user: userSearch,
    address: addressSearch,
  };
  const events = useQuery({
    queryKey: ["events", filters, hours, offset],
    queryFn: () => api.get<Page<EventRow>>(`/events${query({ ...filters, since, limit: LIMIT, offset })}`),
    refetchInterval: 30_000,
  });

  const change = <T,>(setter: (value: T) => void, parse: (raw: string) => T) =>
    (event: React.ChangeEvent<HTMLSelectElement>) => {
      setter(parse(event.target.value));
      setOffset(0);
    };

  const current = { host, category, severity, hours, text, kind, user: userText, address: addressText };
  const applySaved = (item: SavedSearch) => {
    setHost(item.host);
    setCategory(item.category);
    setSeverity(item.severity);
    setHours(item.hours);
    setText(item.text);
    setKind(item.kind);
    setUserText(item.user);
    setAddressText(item.address);
    setOffset(0);
  };

  const detailUser = selected ? textDetail(selected.details, ["user"]) : "";
  const detailAddress = selected ? textDetail(selected.details, ["address", "origin"]) : "";

  return (
    <section className="card">
      <div className="toolbar">
        <div className="search">
          <Search size={15} />
          <input
            className="input"
            placeholder="Mesaj içinde ara"
            value={text}
            onChange={(event) => setText(event.target.value)}
            aria-label="Olay mesajında ara"
          />
        </div>
        {!hostId && (
          <select className="select" value={host} onChange={change(setHost, String)} aria-label="Bilgisayar">
            <option value="">Tüm bilgisayarlar</option>
            {hosts.data?.map((item) => (
              <option key={item.id} value={item.id}>
                {item.display_name}
              </option>
            ))}
          </select>
        )}
        <select className="select" value={category} onChange={change(setCategory, String)} aria-label="Kategori">
          <option value="">Tüm kategoriler</option>
          {Object.entries(CATEGORY_LABEL).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <select className="select" value={severity} onChange={change(setSeverity, String)} aria-label="Önem derecesi">
          <option value="">Tüm önem dereceleri</option>
          {Object.entries(SEVERITY_LABEL).map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </select>
        <select className="select" value={hours} onChange={change(setHours, Number)} aria-label="Zaman aralığı">
          {RANGES.map((range) => (
            <option key={range.value} value={range.value}>
              {range.label}
            </option>
          ))}
        </select>
        <span className="toolbar-spacer" />
        <button
          className="btn"
          onClick={() => api.download(`/reports/events.csv${query({ ...filters, since })}`, "sentinel-olaylar.csv")}
        >
          <Download size={15} /> CSV Dışa Aktar
        </button>
      </div>
      <div className="toolbar">
        <select className="select" value={kind} onChange={change(setKind, String)} aria-label="Kayıt türü">
          <option value="">Tüm kayıt türleri</option>
          {RECORD_KINDS.map((item) => (
            <option key={item.value} value={item.value}>
              {item.label}
            </option>
          ))}
        </select>
        <input
          className="input"
          style={{ width: 180 }}
          placeholder="Kullanıcı"
          value={userText}
          onChange={(event) => setUserText(event.target.value)}
          aria-label="Kullanıcı"
        />
        <input
          className="input"
          style={{ width: 160 }}
          placeholder="Adres"
          value={addressText}
          onChange={(event) => setAddressText(event.target.value)}
          aria-label="Adres"
        />
        {!hostId && <SavedSearches current={current} onApply={applySaved} />}
      </div>

      <ErrorNotice error={events.error} />
      {events.isLoading ? (
        <Loading />
      ) : !events.data?.items.length ? (
        <Empty title="Olay kaydı bulunmuyor">Seçilen ölçütlere uyan bir kayıt yok.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Zaman</th>
                <th>Önem</th>
                {!hostId && <th>Bilgisayar</th>}
                <th>Kategori</th>
                <th>Mesaj</th>
              </tr>
            </thead>
            <tbody>
              {events.data.items.map((event) => (
                <tr key={event.id} className="clickable" onClick={() => setSelected(event)}>
                  <td className="mono" style={{ whiteSpace: "nowrap" }}>
                    {formatDateTime(event.ts)}
                  </td>
                  <td>
                    <SeverityBadge severity={event.severity} />
                  </td>
                  {!hostId && <td>{event.hostname}</td>}
                  <td>{categoryLabel(event.category)}</td>
                  <td style={{ maxWidth: 560 }}>
                    <div className="truncate">{event.message}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Pagination total={events.data?.total ?? 0} limit={LIMIT} offset={offset} onChange={setOffset} />

      {selected && (
        <Drawer
          title="Olay Ayrıntısı"
          subtitle={`${categoryLabel(selected.category)} kaydı`}
          onClose={() => setSelected(null)}
        >
          <div className="row" style={{ marginBottom: 14, flexWrap: "wrap", gap: 8 }}>
            <SeverityBadge severity={selected.severity} />
            <Link
              className="btn small"
              to={`/events/context${query({ host: selected.host_id, ts: selected.ts, id: selected.id })}`}
            >
              Bağlamı göster
            </Link>
            {detailUser && (
              <button
                className="btn small"
                onClick={() => {
                  setUserText(detailUser);
                  setSelected(null);
                }}
              >
                Bu kullanıcıyı süz
              </button>
            )}
            {detailAddress && (
              <button
                className="btn small"
                onClick={() => {
                  setAddressText(detailAddress);
                  setSelected(null);
                }}
              >
                Bu adresi süz
              </button>
            )}
          </div>
          <p style={{ overflowWrap: "anywhere" }}>{selected.message}</p>
          <div className="section-title">Genel Bilgiler</div>
          <dl className="dl">
            <dt>Zaman</dt>
            <dd className="num">{formatDateTime(selected.ts)}</dd>
            <dt>Bilgisayar</dt>
            <dd>{selected.hostname}</dd>
            <dt>Kayıt no</dt>
            <dd className="num">{selected.id}</dd>
          </dl>
          <div className="section-title">Teknik Ayrıntılar</div>
          <Details data={selected.details} />
        </Drawer>
      )}
    </section>
  );
}
