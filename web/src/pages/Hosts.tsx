import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../lib/auth";
import { HostComparison, downloadHosts } from "../components/HostComparison";
import { HostTags } from "../components/HostTags";
import { Search, Star, Download } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Empty, ErrorNotice, HostStatus, Loading, Meter, PageHeader, RiskBadge, Segmented } from "../components/ui";
import { api, type HostSummary } from "../lib/api";
import { formatDateTime, formatRelative } from "../lib/format";
import { workbenchApi } from "../lib/workbenchApi";
import "./Workbench.css";

type Filter = "all" | "online" | "offline" | "risky";

export function HostsPage() {
  const { user, isAdmin } = useAuth();
  const key = `sentinel.watch.${user?.id}`;
  const [watch, setWatch] = useState<string[]>(() => {
    try {
      const ids = JSON.parse(localStorage.getItem(key) ?? "[]");
      return Array.isArray(ids) ? ids.filter(id => typeof id === "string") : [];
    } catch {
      return [];
    }
  });
  const [onlyWatch, setOnlyWatch] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [storageError, setStorageError] = useState(false);
  function toggleWatch(id: string) {
    const next = watch.includes(id) ? watch.filter(item => item !== id) : [...watch, id];
    setWatch(next);
    try {
      localStorage.setItem(key, JSON.stringify(next));
      setStorageError(false);
    } catch {
      setStorageError(true);
    }
  }
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [tag, setTag] = useState("");
  const [tagging, setTagging] = useState<HostSummary | null>(null);
  const tags = useQuery({ queryKey: ["workbench", "tags"], queryFn: workbenchApi.tags, refetchInterval: 60_000 });
  const tagsOf = tags.data?.hosts;
  const known = tags.data?.tags.map((item) => item.tag) ?? [];
  // A tag that was removed everywhere no longer filters anything.
  const activeTag = known.includes(tag) ? tag : "";
  const hosts = useQuery({
    queryKey: ["hosts"],
    queryFn: () => api.get<HostSummary[]>("/hosts"),
    refetchInterval: 15_000,
  });

  const rows = useMemo(() => {
    const needle = text.trim().toLocaleLowerCase("tr-TR");
    return (hosts.data ?? []).filter((host) => {
      if (onlyWatch && !watch.includes(host.id)) return false;
      if (filter === "online" && host.status !== "online") return false;
      if (filter === "offline" && host.status !== "offline") return false;
      if (filter === "risky" && host.risk_score < 40) return false;
      const own = tagsOf?.[host.id] ?? [];
      if (activeTag && !own.includes(activeTag)) return false;
      if (!needle) return true;
      return [host.display_name, host.hostname, host.ip_address, host.os_name, host.os_version, ...own]
        .join(" ")
        .toLocaleLowerCase("tr-TR")
        .includes(needle);
    });
  }, [hosts.data, text, filter, onlyWatch, watch, tagsOf, activeTag]);

  const total = hosts.data?.length ?? 0;
  const online = hosts.data?.filter((host) => host.status === "online").length ?? 0;

  return (
    <>
      <PageHeader
        title="Bilgisayarlar"
        subtitle={`${total} kayıtlı bilgisayar, ${online} çevrimiçi`}
        actions={
          <Link to="/settings" className="btn primary">
            Bilgisayar Ekle
          </Link>
        }
      />
      <section className="card">
        <div className="toolbar">
          <div className="search">
            <Search size={15} />
            <input
              className="input"
              placeholder="Ad, IP adresi, işletim sistemi veya etiket"
              value={text}
              onChange={(event) => setText(event.target.value)}
              aria-label="Bilgisayar ara"
            />
          </div>
          <Segmented
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "Tümü" },
              { value: "online", label: "Çevrimiçi" },
              { value: "offline", label: "Çevrimdışı" },
              { value: "risky", label: "Yüksek Risk" },
            ]}
          />
          <select className="select" value={activeTag} onChange={(event) => setTag(event.target.value)} aria-label="Etiket">
            <option value="">Tüm etiketler</option>
            {tags.data?.tags.map((item) => (
              <option key={item.tag} value={item.tag}>
                {item.tag} ({item.hosts})
              </option>
            ))}
          </select>
        </div>

        <div className="toolbar">
          <button className={onlyWatch ? "btn primary" : "btn"} aria-pressed={onlyWatch} onClick={() => setOnlyWatch(!onlyWatch)}>
            <Star size={15} /> Takip ettiklerim
          </button>
          <span className="muted">{rows.length} sonuç · Karşılaştırmak için en fazla 4 bilgisayar seçin</span>
          <span className="toolbar-spacer" />
          <button className="btn" disabled={!rows.length || hosts.isError}
            onClick={() => downloadHosts(rows, hosts.dataUpdatedAt)}>
            <Download size={15} /> JSON indir
          </button>
        </div>
        {storageError && <p role="alert">Takip listesi bu tarayıcıya kaydedilemedi.</p>}
        {selected.length > 0 && <HostComparison
          hosts={(hosts.data ?? []).filter(h => selected.includes(h.id))}
          clear={() => setSelected([])} />}
        <ErrorNotice error={hosts.error} />
        <ErrorNotice error={tags.error} />
        {hosts.isLoading ? (
          <Loading />
        ) : total === 0 ? (
          <Empty title="Henüz kayıtlı bilgisayar yok">
            İzlemek istediğiniz bilgisayarlara ajanı kurmak için <Link to="/settings">Ayarlar</Link> sayfasındaki
            adımları izleyin.
          </Empty>
        ) : rows.length === 0 ? (
          <Empty title="Sonuç bulunamadı">Arama ölçütlerine uyan bir bilgisayar yok.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Seç / Takip</th>
                  <th>Bilgisayar</th>
                  <th>Durum</th>
                  <th>İşletim Sistemi</th>
                  <th>Risk</th>
                  <th>İşlemci</th>
                  <th>Bellek</th>
                  <th>Disk</th>
                  <th className="right">Açık Uyarı</th>
                  <th>Son Veri</th>
                  {isAdmin && <th aria-label="İşlemler" />}
                </tr>
              </thead>
              <tbody>
                {rows.map((host) => {
                  const live = host.status === "online";
                  return (
                    <tr key={host.id} className="clickable" onClick={() => navigate(`/hosts/${host.id}`)}>
                      <td onClick={event => event.stopPropagation()}>
                        <input type="checkbox" aria-label={`${host.display_name} karşılaştır`}
                          checked={selected.includes(host.id)}
                          disabled={selected.length >= 4 && !selected.includes(host.id)}
                          onChange={() => setSelected(ids => ids.includes(host.id)
                            ? ids.filter(id => id !== host.id) : [...ids, host.id])} />
                        <button className="btn" aria-label={`${host.display_name} takip`}
                          aria-pressed={watch.includes(host.id)} onClick={() => toggleWatch(host.id)}>
                          <Star size={15} fill={watch.includes(host.id) ? "currentColor" : "none"} />
                        </button>
                      </td>
                      <td>
                        <div className="cell-title">{host.display_name}</div>
                        <div className="cell-sub mono">{host.ip_address || "-"}</div>
                        {tagsOf?.[host.id] && (
                          <div className="wb-chips wb-host-tags">
                            {tagsOf[host.id]!.map((item) => (
                              <span className="badge" key={item}>
                                {item}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td>
                        <HostStatus status={host.status} />
                      </td>
                      <td>
                        <div>{host.os_name}</div>
                        <div className="cell-sub truncate" style={{ maxWidth: 200 }}>
                          {host.os_version}
                        </div>
                      </td>
                      <td>
                        <RiskBadge score={host.risk_score} />
                      </td>
                      <td>
                        <Meter value={live ? host.cpu : null} />
                      </td>
                      <td>
                        <Meter value={live ? host.mem : null} />
                      </td>
                      <td>
                        <Meter value={host.disk} />
                      </td>
                      <td className="right num">{host.open_alerts}</td>
                      <td className="num" title={formatDateTime(host.last_seen)}>
                        {formatRelative(host.last_seen)}
                      </td>
                      {isAdmin && (
                        <td className="right" onClick={(event) => event.stopPropagation()}>
                          <button className="btn small" disabled={!tags.data} onClick={() => setTagging(host)}>
                            Etiketle
                          </button>
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      {tagging && (
        <HostTags
          host={tagging}
          current={tagsOf?.[tagging.id] ?? []}
          known={known}
          onClose={() => setTagging(null)}
        />
      )}
    </>
  );
}
