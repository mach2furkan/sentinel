import { useQuery } from "@tanstack/react-query";
import { LifeBuoy } from "lucide-react";
import { Link } from "react-router-dom";
import { DownloadButton } from "../components/Assurance";
import { Card, Empty, ErrorNotice, Loading, PageHeader, Stat } from "../components/ui";
import { useAuth } from "../lib/auth";
import { byGroup, CHECK_LABEL, CHECK_TONE } from "../lib/team";
import { teamApi } from "../lib/teamApi";
import "./Workbench.css";

export function ReadinessPage() {
  const { isAdmin } = useAuth();
  const state = useQuery({ queryKey: ["readiness"], queryFn: teamApi.readiness, enabled: isAdmin, refetchInterval: 60_000 });
  if (!isAdmin) return <Empty title="Bu sayfayı yalnızca yöneticiler görebilir" />;
  const data = state.data;
  return (
    <>
      <PageHeader
        title="Kurulum Denetimi"
        subtitle="Sentinel günlük kullanıma hazır mı, eksik kalan ne ve neden önemli?"
        actions={
          <DownloadButton title="Sürüm, tablo boyutları ve ayarlar; bilgisayar adı, kişi, adres veya gizli değer içermez" run={teamApi.support}>
            <LifeBuoy size={14} /> Destek dosyası
          </DownloadButton>
        }
      />
      <ErrorNotice error={state.error} />
      {!data ? (
        !state.error && <Loading />
      ) : (
        <div className="stack">
          <div className="grid cols-4">
            <Stat label="Hazırlık puanı" value={data.score} unit="/ 100" foot="Gerekli eksikler üç kat ağır sayılır" />
            <Stat label="Gerekli" value={data.counts.fail} foot="Kullanımdan önce tamamlanmalı" />
            <Stat label="Önerilir" value={data.counts.warn} foot="Kurulumu güçlendirir" />
            <Stat label="Tamam" value={data.counts.ok} foot={`${data.checks.length} denetimden`} />
          </div>
          {byGroup(data.checks).map(([group, checks]) => (
            <Card key={group} title={group} flush>
              <div className="table-wrap">
                <table className="table">
                  <tbody>
                    {checks.map((check) => (
                      <tr key={check.key}>
                        <td style={{ width: 120 }}>
                          <span className="badge">
                            <span className={`dot ${CHECK_TONE[check.state]}`} />
                            {CHECK_LABEL[check.state]}
                          </span>
                        </td>
                        <td>
                          <div className="cell-title">{check.title}</div>
                          <div className="cell-sub">{check.detail}</div>
                          {check.advice && <div style={{ marginTop: 4 }}>{check.advice}</div>}
                        </td>
                        <td className="right">{check.link && <Link className="btn small" to={check.link}>Aç</Link>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
