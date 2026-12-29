import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Details, Drawer, Empty, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge } from "../components/ui";
import { api, query, type HostSummary } from "../lib/api";
import { categoryLabel, CATEGORY_LABEL, formatDateTime } from "../lib/format";
import {
  patternParts, scopeText, share, type PatternAnswer, type SearchAnswer, type SearchHit, type SimilarAnswer,
} from "../lib/textSearch";

const EXAMPLES = ["hatalı parola denemesi", "servis kuruldu", "disk hatası", "failed login"];

/** Search by meaning over the event records: ranked answers, similar records and kinds of message. */
export function EventSearchPage() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "patterns" ? "patterns" : "search";
  const q = params.get("q") ?? "";
  const [text, setText] = useState(q);
  const [host, setHost] = useState("");
  const [category, setCategory] = useState("");
  const [hours, setHours] = useState(168);
  const [rare, setRare] = useState(true);
  const [selected, setSelected] = useState<SearchHit | null>(null);
  const filters = { host_id: host, category, hours };

  const hosts = useQuery({ queryKey: ["hosts"], queryFn: () => api.get<HostSummary[]>("/hosts") });
  const answer = useQuery({
    queryKey: ["event-search", q, filters],
    queryFn: () => api.get<SearchAnswer>(`/events/search${query({ q, ...filters, limit: 30 })}`),
    enabled: tab === "search" && !!q,
    placeholderData: keepPreviousData,
  });
  const patterns = useQuery({
    queryKey: ["event-patterns", rare, filters],
    queryFn: () => api.get<PatternAnswer>(`/events/patterns${query({ ...filters, rare: String(rare), limit: 100 })}`),
    enabled: tab === "patterns",
    placeholderData: keepPreviousData,
  });

  const ask = (value: string) => {
    setText(value);
    setParams(value.trim() ? { q: value.trim() } : {});
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    ask(text);
  };
  const best = answer.data?.items[0]?.score ?? 0;

  return (
    <>
      <PageHeader
        title="Akıllı Arama"
        subtitle="Kayıtları sorguya uygunluğuna göre sıralar, benzerlerini bulur ve kalıplarına ayırır"
        actions={
          <Segmented
            value={tab}
            options={[
              { value: "search", label: "Arama" },
              { value: "patterns", label: "Kalıplar" },
            ]}
            onChange={(value) => setParams(value === "patterns" ? { tab: "patterns" } : q ? { q } : {})}
          />
        }
      />
      <section className="card">
        <form className="toolbar" onSubmit={submit}>
          {tab === "search" ? (
            <>
              <div className="search" style={{ flex: "1 1 320px", maxWidth: 520 }}>
                <Search size={15} />
                <input
                  className="input"
                  style={{ width: "100%" }}
                  autoFocus
                  maxLength={300}
                  placeholder="Ne arıyorsunuz? Örneğin: hatalı parola denemesi"
                  value={text}
                  onChange={(event) => setText(event.target.value)}
                  aria-label="Kayıtlarda ara"
                />
              </div>
              <button className="btn primary" type="submit">
                Ara
              </button>
            </>
          ) : (
            <Segmented
              value={rare ? "rare" : "common"}
              options={[
                { value: "rare", label: "Önce nadir" },
                { value: "common", label: "Önce sık" },
              ]}
              onChange={(value) => setRare(value === "rare")}
            />
          )}
          <select className="select" value={host} onChange={(event) => setHost(event.target.value)} aria-label="Bilgisayar">
            <option value="">Tüm bilgisayarlar</option>
            {hosts.data?.map((item) => (
              <option key={item.id} value={item.id}>
                {item.display_name}
              </option>
            ))}
          </select>
          <select className="select" value={category} onChange={(event) => setCategory(event.target.value)} aria-label="Kategori">
            <option value="">Tüm kategoriler</option>
            {Object.entries(CATEGORY_LABEL).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select className="select" value={hours} onChange={(event) => setHours(Number(event.target.value))} aria-label="Zaman aralığı">
            <option value={24}>Son 24 saat</option>
            <option value={168}>Son 7 gün</option>
            <option value={0}>Tüm kayıtlar</option>
          </select>
        </form>

        {tab === "search" ? (
          <>
            <ErrorNotice error={answer.error} />
            {!q ? (
              <Empty title="Aradığınızı kendi sözcüklerinizle yazın">
                Türkçe sorgu İngilizce kayıtları da bulur.
                <div className="row" style={{ justifyContent: "center", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
                  {EXAMPLES.map((example) => (
                    <button key={example} className="btn small" onClick={() => ask(example)}>
                      {example}
                    </button>
                  ))}
                </div>
              </Empty>
            ) : answer.isLoading ? (
              <Loading />
            ) : !answer.data?.items.length ? (
              !answer.error && <Empty title="Uygun kayıt bulunamadı">Başka sözcükler veya daha geniş bir zaman aralığı deneyin.</Empty>
            ) : (
              <>
                <p className="muted" style={{ margin: "0 0 10px", padding: "0 16px" }}>
                  {scopeText(answer.data)} arandı · {answer.data.took_ms.toLocaleString("tr-TR")} ms
                </p>
                <HitTable items={answer.data.items} best={best} onOpen={setSelected} />
              </>
            )}
          </>
        ) : (
          <>
            <ErrorNotice error={patterns.error} />
            {patterns.isLoading ? (
              <Loading />
            ) : !patterns.data?.items.length ? (
              !patterns.error && <Empty title="Kayıt yok">Seçilen aralıkta olay kaydı bulunmuyor.</Empty>
            ) : (
              <>
                <p className="muted" style={{ margin: "0 0 10px", padding: "0 16px" }}>
                  {scopeText(patterns.data)} {patterns.data.patterns.toLocaleString("tr-TR")} kalıba ayrıldı
                </p>
                <div className="table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Önem</th>
                        <th>Kalıp</th>
                        <th className="right">Kayıt</th>
                        <th className="right">Bilgisayar</th>
                        <th className="right">Nadirlik</th>
                        <th>Son görülme</th>
                      </tr>
                    </thead>
                    <tbody>
                      {patterns.data.items.map((row) => (
                        <tr key={row.event_id} className="clickable" onClick={() => ask(row.example)} title={row.example}>
                          <td>
                            <SeverityBadge severity={row.severity} />
                          </td>
                          <td style={{ overflowWrap: "anywhere" }}>
                            {patternParts(row.pattern).map((part, index) => (
                              <span key={index} className={part.variable ? "muted" : undefined}>
                                {part.text}
                              </span>
                            ))}{" "}
                            {row.new && <span className="badge">Yeni</span>}
                          </td>
                          <td className="right num">{row.count.toLocaleString("tr-TR")}</td>
                          <td className="right num">{row.hosts}</td>
                          <td className="right num">{row.surprise.toLocaleString("tr-TR")} bit</td>
                          <td className="mono" style={{ whiteSpace: "nowrap" }}>
                            {formatDateTime(row.last)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </>
        )}
      </section>
      {selected && <HitDrawer hit={selected} hours={hours} onOpen={setSelected} onClose={() => setSelected(null)} />}
    </>
  );
}

function HitTable({ items, best, onOpen }: { items: SearchHit[]; best: number; onOpen: (hit: SearchHit) => void }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Uygunluk</th>
            <th>Mesaj</th>
            <th>Önem</th>
            <th>Bilgisayar</th>
            <th className="right">Yineleme</th>
            <th>Son görülme</th>
          </tr>
        </thead>
        <tbody>
          {items.map((hit) => (
            <tr key={hit.id} className="clickable" onClick={() => onOpen(hit)}>
              <td style={{ width: 120 }}>
                <div className="meter" title={`Puan ${hit.score.toLocaleString("tr-TR")}`}>
                  <div className="meter-track">
                    <div className="meter-fill" style={{ width: `${share(hit.score, best)}%` }} />
                  </div>
                </div>
              </td>
              <td style={{ overflowWrap: "anywhere" }}>
                {hit.message}
                <div className="muted">Eşleşen: {hit.matched.map((item) => item.word).join(", ")}</div>
              </td>
              <td>
                <SeverityBadge severity={hit.severity} />
              </td>
              <td>{hit.hosts > 1 ? `${hit.hosts} bilgisayar` : hit.hostname}</td>
              <td className="right num">{hit.count.toLocaleString("tr-TR")}</td>
              <td className="mono" style={{ whiteSpace: "nowrap" }}>
                {formatDateTime(hit.ts)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HitDrawer(props: { hit: SearchHit; hours: number; onOpen: (hit: SearchHit) => void; onClose: () => void }) {
  const { hit, hours } = props;
  const similar = useQuery({
    queryKey: ["event-similar", hit.id, hours],
    queryFn: () => api.get<SimilarAnswer>(`/events/${hit.id}/similar${query({ hours })}`),
  });
  return (
    <Drawer title="Olay Ayrıntısı" subtitle={`${categoryLabel(hit.category)} kaydı`} onClose={props.onClose}>
      <div className="row" style={{ marginBottom: 14, gap: 8 }}>
        <SeverityBadge severity={hit.severity} />
        <Link className="btn small" to={`/events/context${query({ host: hit.host_id, ts: hit.ts, id: hit.id })}`}>
          Bağlamı göster
        </Link>
      </div>
      <p style={{ overflowWrap: "anywhere" }}>{hit.message}</p>
      <dl className="dl">
        <dt>Zaman</dt>
        <dd className="num">{formatDateTime(hit.ts)}</dd>
        <dt>Bilgisayar</dt>
        <dd>{hit.hostname}</dd>
      </dl>
      <div className="section-title">Benzer Kayıtlar</div>
      <ErrorNotice error={similar.error} />
      {similar.isLoading ? (
        <Loading />
      ) : !similar.data?.items.length ? (
        <p className="muted">Bu kayda benzeyen başka bir kayıt yok.</p>
      ) : (
        <table className="table">
          <tbody>
            {similar.data.items.map((item) => (
              <tr key={item.id} className="clickable" onClick={() => props.onOpen(item)}>
                <td className="num" style={{ whiteSpace: "nowrap" }} title="Kosinüs benzerliği">
                  %{Math.round(item.score * 100)}
                </td>
                <td style={{ overflowWrap: "anywhere" }}>
                  {item.message}
                  <div className="muted">
                    {item.hostname} · {formatDateTime(item.ts)}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="section-title">Teknik Ayrıntılar</div>
      <Details data={hit.details} />
    </Drawer>
  );
}
