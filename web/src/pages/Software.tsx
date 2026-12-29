import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { SoftwarePolicy } from "../components/Assurance";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Pagination, Segmented, Stat } from "../components/ui";
import { formatNumber } from "../lib/format";
import { governanceApi } from "../lib/governanceApi";

const LIMIT = 50;

type View = "inventory" | "policy";

export function SoftwarePage() {
  const [params, setParams] = useSearchParams();
  const view: View = params.get("view") === "policy" ? "policy" : "inventory";
  return (
    <>
      <PageHeader
        title="Yazılım Envanteri"
        subtitle="Bilgisayarlarda kurulu programlar, sürümleri ve kurumun yazılım ilkesi. Kurulum, kaldırma ve güncellemeler olay kaydına yazılır."
        actions={
          <Segmented
            value={view}
            onChange={(next: View) => setParams(next === "policy" ? { view: next } : {}, { replace: true })}
            options={[
              { value: "inventory", label: "Envanter" },
              { value: "policy", label: "Yazılım ilkesi" },
            ]}
          />
        }
      />
      {view === "policy" ? <SoftwarePolicy /> : <Inventory />}
    </>
  );
}

function Inventory() {
  const [term, setTerm] = useState("");
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const software = useQuery({
    queryKey: ["fleet", "software", term, offset],
    queryFn: () => governanceApi.software(term, LIMIT, offset),
    refetchInterval: 60_000,
    placeholderData: (previous) => previous,
  });
  const data = software.data;
  return (
    <>
      <ErrorNotice error={software.error} />
      {!data ? (
        !software.error && <Loading />
      ) : (
        <div className="stack">
          <div className="grid cols-4">
            <Stat label="Farklı program" value={formatNumber(data.total)} />
            <Stat label="Liste bildiren bilgisayar" value={`${data.reporting} / ${data.hosts_total}`} />
            <Stat label="Birden çok sürümü olan" value={formatNumber(data.mixed)} foot="Sürüm farkı olan programlar" />
            <Stat label="Tek bilgisayarda" value={formatNumber(data.single)} foot="Yaygın olmayan programlar" />
          </div>
          <Card title="Programlar" flush>
            <div className="toolbar">
              <div className="search">
                <Search size={15} />
                <input
                  className="input"
                  value={term}
                  placeholder="Program veya yayıncı"
                  aria-label="Yazılım ara"
                  onChange={(event) => {
                    setTerm(event.target.value);
                    setOffset(0);
                  }}
                />
              </div>
              <span className="toolbar-spacer" />
              <Link className="btn" to="/events?category=software">
                Yazılım olayları
              </Link>
            </div>
            {data.programs.length === 0 ? (
              <Empty title="Program bulunamadı" />
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Program</th>
                      <th>Yayıncı</th>
                      <th className="right">Bilgisayar</th>
                      <th>Sürümler</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.programs.map((program) => (
                      <Fragment key={program.name}>
                        <tr className="clickable" aria-expanded={open === program.name} onClick={() => setOpen(open === program.name ? null : program.name)}>
                          <td className="cell-title">{program.name}</td>
                          <td>{program.vendor || "-"}</td>
                          <td className="right num">{formatNumber(program.host_count)}</td>
                          <td>
                            <div className="wb-chips">
                              {program.versions.slice(0, 4).map((item) => (
                                <span className="badge mono" key={item.version}>
                                  {item.version || "sürüm yok"}
                                  {program.versions.length > 1 && <span className="muted">{item.hosts}</span>}
                                </span>
                              ))}
                              {program.versions.length > 4 && <span className="muted">+{program.versions.length - 4}</span>}
                            </div>
                          </td>
                        </tr>
                        {open === program.name && (
                          <tr>
                            <td colSpan={4}>
                              <div className="wb-chips">
                                {program.hosts.map((host) => (
                                  <Link className="badge" key={host.host_id} to={`/hosts/${host.host_id}?tab=software`}>
                                    {host.name}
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
            <Pagination total={data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </Card>
        </div>
      )}
    </>
  );
}
