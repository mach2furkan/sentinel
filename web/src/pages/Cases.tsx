import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Drawer, Empty, ErrorNotice, Loading, PageHeader, Pagination, Segmented, SeverityBadge } from "../components/ui";
import { useAuth } from "../lib/auth";
import { formatDateTime, formatRelative, SEVERITY_LABEL } from "../lib/format";
import { CASE_STATUS_LABEL, CASE_STATUS_TONE } from "../lib/workbench";
import { workbenchApi, type CaseSeverity, type CaseStatus } from "../lib/workbenchApi";
import "./Workbench.css";

const LIMIT = 50;
const STATUSES: { value: CaseStatus | ""; label: string }[] = [
  { value: "", label: "Tümü" },
  { value: "open", label: CASE_STATUS_LABEL.open },
  { value: "investigating", label: CASE_STATUS_LABEL.investigating },
  { value: "closed", label: CASE_STATUS_LABEL.closed },
];
export const CASE_SEVERITIES: CaseSeverity[] = ["critical", "high", "medium", "low"];

export function CaseStatusBadge({ status }: { status: CaseStatus }) {
  return (
    <span className="badge">
      <span className={`dot ${CASE_STATUS_TONE[status]}`} />
      {CASE_STATUS_LABEL[status]}
    </span>
  );
}

function NewCase({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<CaseSeverity>("medium");
  const create = useMutation({
    mutationFn: () => workbenchApi.createCase({ title, description, severity }),
    onSuccess: (item) => {
      client.invalidateQueries({ queryKey: ["cases"] });
      navigate(`/cases/${item.id}`);
    },
  });

  return (
    <Drawer title="Yeni vaka" onClose={onClose}>
      <form
        className="wb-form"
        onSubmit={(event) => {
          event.preventDefault();
          create.mutate();
        }}
      >
        <ErrorNotice error={create.error} />
        <label className="field">
          <span className="field-label">Başlık</span>
          <input className="input" value={title} minLength={3} maxLength={200} required autoFocus onChange={(event) => setTitle(event.target.value)} />
        </label>
        <label className="field">
          <span className="field-label">Önem</span>
          <select className="select" value={severity} onChange={(event) => setSeverity(event.target.value as CaseSeverity)}>
            {CASE_SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {SEVERITY_LABEL[value]}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Açıklama</span>
          <textarea className="input" rows={5} value={description} maxLength={4000} onChange={(event) => setDescription(event.target.value)} />
        </label>
        <div className="field-hint">Uyarılar vaka açıldıktan sonra vaka sayfasından eklenir.</div>
        <div className="wb-actions">
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" disabled={create.isPending || title.trim().length < 3}>
            Vakayı aç
          </button>
        </div>
      </form>
    </Drawer>
  );
}

export function CasesPage() {
  const { isAdmin } = useAuth();
  const [status, setStatus] = useState<CaseStatus | "">("");
  const [offset, setOffset] = useState(0);
  const [creating, setCreating] = useState(false);
  const cases = useQuery({
    queryKey: ["cases", "list", status, offset],
    queryFn: () => workbenchApi.cases(status, LIMIT, offset),
    refetchInterval: 30_000,
  });
  const data = cases.data;

  return (
    <>
      <PageHeader
        title="Vakalar"
        subtitle="Bir olaya ait uyarıların sorumlusu, durumu, notları ve sonucuyla birlikte izlendiği kayıtlar."
        actions={
          isAdmin && (
            <button className="btn primary" onClick={() => setCreating(true)}>
              Yeni vaka
            </button>
          )
        }
      />
      <section className="card">
        <div className="toolbar">
          <Segmented
            value={status}
            options={STATUSES}
            onChange={(value) => {
              setStatus(value);
              setOffset(0);
            }}
          />
        </div>
        <ErrorNotice error={cases.error} />
        {!data ? (
          cases.isLoading && <Loading />
        ) : data.items.length === 0 ? (
          <Empty title="Vaka yok">
            {status ? "Bu durumda bir vaka bulunmuyor." : "Henüz hiçbir olay için vaka açılmadı."}
          </Empty>
        ) : (
          <>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Vaka</th>
                    <th>Önem</th>
                    <th>Durum</th>
                    <th>Sorumlu</th>
                    <th className="right">Uyarı</th>
                    <th className="right">Etkin uyarı</th>
                    <th className="right">Bilgisayar</th>
                    <th>Güncellendi</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((item) => (
                    <tr key={item.id}>
                      <td className="wb-wrap">
                        <Link to={`/cases/${item.id}`} className="cell-title">
                          {item.title}
                        </Link>
                        <div className="cell-sub">
                          #{item.id} · {item.created_by}
                        </div>
                      </td>
                      <td>
                        <SeverityBadge severity={item.severity} />
                      </td>
                      <td>
                        <CaseStatusBadge status={item.status} />
                      </td>
                      <td>{item.owner ?? <span className="muted">Atanmamış</span>}</td>
                      <td className="right num">{item.alert_count}</td>
                      <td className="right num">{item.active_alerts}</td>
                      <td className="right num">{item.host_count}</td>
                      <td className="num" title={formatDateTime(item.updated_at)}>
                        {formatRelative(item.updated_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination total={data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </section>
      {creating && <NewCase onClose={() => setCreating(false)} />}
    </>
  );
}
