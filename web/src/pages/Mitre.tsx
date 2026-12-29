import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, ErrorNotice, Loading, PageHeader, Segmented, SeverityBadge, Stat } from "../components/ui";
import { DownloadButton } from "../components/Assurance";
import { assuranceApi } from "../lib/assuranceApi";
import { api, type MitreMatrix, type MitreTechniqueCell } from "../lib/api";

type Mode = "active" | "recent";

/** Shade of a technique cell: stronger with more alerts, relative to the busiest technique. */
function heat(count: number, highest: number): string | undefined {
  if (!count) return undefined;
  const share = Math.round(18 + 62 * (count / Math.max(highest, 1)));
  return `color-mix(in srgb, var(--critical) ${share}%, var(--surface))`;
}

function Technique({ cell, count, highest }: { cell: MitreTechniqueCell; count: number; highest: number }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`matrix-cell ${count ? "hot" : ""}`} style={{ background: heat(count, highest) }}>
      <button className="matrix-cell-head" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className="mono">{cell.id}</span>
        {count > 0 && <span className="matrix-count">{count}</span>}
      </button>
      <div className="matrix-cell-name">{cell.name}</div>
      <div className="cell-sub">{cell.rules.length} kural</div>
      {open && (
        <ul className="matrix-rules">
          {cell.rules.map((rule) => (
            <li key={rule.key}>
              <SeverityBadge severity={rule.severity} /> {rule.title}
            </li>
          ))}
          <li>
            <a href={`https://attack.mitre.org/techniques/${cell.id.replace(".", "/")}/`} target="_blank" rel="noreferrer">
              attack.mitre.org
            </a>
          </li>
        </ul>
      )}
    </div>
  );
}

export function MitrePage() {
  const [mode, setMode] = useState<Mode>("active");
  const matrix = useQuery({ queryKey: ["mitre"], queryFn: () => api.get<MitreMatrix>("/mitre"), refetchInterval: 30_000 });
  const data = matrix.data;
  const count = (cell: MitreTechniqueCell) => (mode === "active" ? cell.active : cell.recent);
  const highest = Math.max(0, ...(data?.tactics ?? []).flatMap((tactic) => tactic.techniques.map(count)));
  const hotTactics = (data?.tactics ?? []).filter((tactic) => (mode === "active" ? tactic.active : tactic.recent) > 0).length;

  return (
    <>
      <PageHeader
        title="ATT&CK Matrisi"
        subtitle="Tespit kurallarının MITRE ATT&CK taktik ve tekniklerine göre kapsamı ve uyarıların saldırı aşamalarına dağılımı"
        actions={
          <>
            <DownloadButton title="MITRE ATT&CK Navigator katmanı: kural kapsamı" run={() => assuranceApi.layer("rules")}>
              Kapsam katmanı
            </DownloadButton>
            <DownloadButton title="MITRE ATT&CK Navigator katmanı: seçili uyarılar" run={() => assuranceApi.layer(mode)}>
              Uyarı katmanı
            </DownloadButton>
            <Segmented
              value={mode}
              onChange={setMode}
              options={[
                { value: "active", label: "Etkin uyarılar" },
                { value: "recent", label: "Son 30 gün" },
              ]}
            />
          </>
        }
      />
      <ErrorNotice error={matrix.error} />
      {matrix.isLoading || !data ? (
        <Loading />
      ) : (
        <div className="stack">
          <div className="grid cols-4">
            <Stat label="Kapsanan taktik" value={data.tactics.filter((tactic) => tactic.techniques.length).length} unit={`/ ${data.tactics.length}`} />
            <Stat label="Kapsanan teknik" value={data.techniques} />
            <Stat label="Tekniğe bağlı kural" value={data.rules_mapped} unit={`/ ${data.rules_total}`} />
            <Stat
              label={mode === "active" ? "Uyarı bulunan aşama" : "Son 30 günde görülen aşama"}
              value={hotTactics}
              foot={hotTactics >= 3 ? "Birden çok aşama etkin: uyarıları birlikte inceleyin" : undefined}
            />
          </div>
          <Card
            title="Taktikler ve Teknikler"
            note="Renk, tekniğe bağlı kuralların uyarı sayısını gösterir. Kuralları görmek için tekniğe tıklayın."
            actions={<Link to="/rules">Kural kataloğu</Link>}
          >
            <div className="matrix">
              {data.tactics.map((tactic) => (
                <div className="matrix-column" key={tactic.id}>
                  <div className="matrix-tactic">
                    <div className="cell-title">{tactic.title}</div>
                    <div className="cell-sub">{tactic.techniques.length} teknik</div>
                  </div>
                  {tactic.techniques.map((cell) => (
                    <Technique key={cell.id} cell={cell} count={count(cell)} highest={highest} />
                  ))}
                </div>
              ))}
            </div>
          </Card>
        </div>
      )}
    </>
  );
}
