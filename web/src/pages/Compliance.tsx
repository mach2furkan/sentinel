import { useQuery } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Share } from "../components/Governance";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Segmented, Stat } from "../components/ui";
import { formatDateTime, formatNumber } from "../lib/format";
import { shareTone } from "../lib/governance";
import { governanceApi, type Compliance } from "../lib/governanceApi";

const SCOPE = { host: "bilgisayar", account: "yönetici hesabı", server: "sunucu" } as const;

function Control({ control }: { control: Compliance["controls"][number] }) {
  const measured = control.passed + control.failed;
  return (
    <section className="card gv-control">
      <div className="row-between">
        <h3>{control.title}</h3>
        <span className={`dot ${shareTone(control.share)}`} />
      </div>
      <div className="gv-control-refs">
        <span className="badge">CIS {control.cis}</span>
        <span className="badge">ISO 27001 {control.iso}</span>
      </div>
      <Share value={control.share} />
      <div className="gv-control-foot">
        {measured === 0 ? "Ölçülemedi" : `${measured} ${SCOPE[control.scope]} içinde ${control.passed} uygun`}
        {control.unknown > 0 && measured > 0 && `, ${control.unknown} bilinmiyor`}
      </div>
      {control.failed > 0 && (
        <>
          <div>{control.advice}</div>
          <details>
            <summary className="gv-control-foot">Uygun olmayanlar ({control.failed})</summary>
            <div className="wb-chips" style={{ marginTop: 8 }}>
              {control.failing.map((item) =>
                item.host_id ? (
                  <Link className="badge" key={item.host_id} to={`/hosts/${item.host_id}?tab=security`}>
                    {item.name}
                  </Link>
                ) : (
                  <span className="badge" key={item.name}>
                    {item.name}
                  </span>
                ),
              )}
            </div>
          </details>
        </>
      )}
    </section>
  );
}

export function CompliancePage() {
  const [view, setView] = useState<"all" | "failing">("all");
  const report = useQuery({ queryKey: ["compliance"], queryFn: governanceApi.compliance, refetchInterval: 60_000 });
  const data = report.data;
  if (!data) return report.error ? <ErrorNotice error={report.error} /> : <Loading />;
  const shown = data.controls.filter((control) => view === "all" || control.failed > 0);
  return (
    <>
      <PageHeader
        title="Uyumluluk"
        subtitle={`CIS Controls v8 ve ISO/IEC 27001:2022 maddelerinden ölçülebilenler · ${formatDateTime(data.generated_at)}`}
        actions={
          <>
            <Segmented
              value={view}
              options={[
                { value: "all", label: "Tümü" },
                { value: "failing", label: "Eksikler" },
              ]}
              onChange={setView}
            />
            <button className="btn" onClick={() => window.print()}>
              <Printer size={15} /> Yazdır / PDF
            </button>
          </>
        }
      />
      <div className="stack">
        <div className="grid cols-4">
          <Stat label="Genel uyum" value={data.score === null ? "-" : `%${data.score}`} foot="Ölçülen denetimlerin ortalaması" />
          <Stat label="Tam karşılanan" value={`${data.satisfied} / ${data.assessed}`} />
          <Stat label="Eksiği olan" value={formatNumber(data.controls.filter((control) => control.failed > 0).length)} />
          <Stat label="Ölçülemeyen" value={formatNumber(data.total - data.assessed)} foot={`${data.hosts} bilgisayar değerlendirildi`} />
        </div>
        {shown.length === 0 ? (
          <Card>
            <Empty title="Eksik denetim yok" />
          </Card>
        ) : (
          <div className="gv-controls">
            {shown.map((control) => (
              <Control key={control.key} control={control} />
            ))}
          </div>
        )}
        <p className="muted">
          Bu görünüm ajanların bildirdiği teknik durumu gösterir. Standartların süreç ve belge maddelerini kapsamaz, belgelendirme yerine geçmez.
        </p>
      </div>
    </>
  );
}
