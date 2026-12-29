import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Printer } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { CaseTasks } from "../components/Governance";
import { Card, Drawer, Empty, ErrorNotice, Loading, PageHeader, SeverityBadge, StatusBadge } from "../components/ui";
import { DownloadButton } from "../components/Assurance";
import { CaseEvidence } from "../components/Estate";
import { CaseReview, MergeCase } from "../components/Team";
import { estateApi } from "../lib/estateApi";
import { api, query, type Alert, type Page, type User } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime, SEVERITY_LABEL } from "../lib/format";
import { pickableAlerts } from "../lib/workbench";
import { workbenchApi, type CaseChanges, type CaseDetail, type CaseSeverity } from "../lib/workbenchApi";
import { CASE_SEVERITIES, CaseStatusBadge } from "./Cases";
import "./Workbench.css";

/** A change to the case; the page is reloaded from the server afterwards. */
function useCaseMutation<T>(run: (value: T) => Promise<unknown>, done?: () => void) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: run,
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["cases"] });
      done?.();
    },
  });
}

function EditCase({ item, onClose }: { item: CaseDetail; onClose: () => void }) {
  const [title, setTitle] = useState(item.title);
  const [description, setDescription] = useState(item.description);
  const [severity, setSeverity] = useState<CaseSeverity>(item.severity);
  const [owner, setOwner] = useState(item.owner ?? "");
  const users = useQuery({ queryKey: ["cases", "users"], queryFn: () => api.get<User[]>("/users") });
  const save = useCaseMutation(
    (changes: CaseChanges) => workbenchApi.updateCase(item.id, changes),
    onClose,
  );

  return (
    <Drawer title="Vakayı düzenle" subtitle={`#${item.id}`} onClose={onClose}>
      <form
        className="wb-form"
        onSubmit={(event) => {
          event.preventDefault();
          save.mutate({ title, description, severity, owner: owner || null });
        }}
      >
        <ErrorNotice error={save.error ?? users.error} />
        <label className="field">
          <span className="field-label">Başlık</span>
          <input className="input" value={title} minLength={3} maxLength={200} required onChange={(event) => setTitle(event.target.value)} />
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
          <span className="field-label">Sorumlu</span>
          <select className="select" value={owner} onChange={(event) => setOwner(event.target.value)}>
            <option value="">Atanmamış</option>
            {item.owner && !users.data?.some((user) => user.username === item.owner) && (
              <option value={item.owner}>{item.owner}</option>
            )}
            {users.data?.map((user) => (
              <option key={user.id} value={user.username}>
                {user.username}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Açıklama</span>
          <textarea className="input" rows={6} value={description} maxLength={4000} onChange={(event) => setDescription(event.target.value)} />
        </label>
        <div className="wb-actions">
          <button className="btn" type="button" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" type="submit" disabled={save.isPending || title.trim().length < 3}>
            Kaydet
          </button>
        </div>
      </form>
    </Drawer>
  );
}

function AlertPicker({ item, onClose }: { item: CaseDetail; onClose: () => void }) {
  const [text, setText] = useState("");
  const [chosen, setChosen] = useState<number[]>([]);
  const active = useQuery({
    queryKey: ["cases", "picker"],
    queryFn: () => api.get<Page<Alert>>(`/alerts${query({ status: "active", limit: 100 })}`),
  });
  const add = useCaseMutation((ids: number[]) => workbenchApi.addCaseAlerts(item.id, ids), onClose);
  const rows = pickableAlerts(active.data?.items ?? [], item.alerts.map((alert) => alert.id), text);

  return (
    <Drawer
      title="Uyarı ekle"
      subtitle="Etkin uyarılar"
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" disabled={chosen.length === 0 || add.isPending} onClick={() => add.mutate(chosen)}>
            Seçilenleri ekle ({chosen.length})
          </button>
        </>
      }
    >
      <ErrorNotice error={add.error ?? active.error} />
      <input
        className="input"
        style={{ width: "100%", marginBottom: 8 }}
        placeholder="Başlık, bilgisayar veya kural"
        aria-label="Uyarılarda süz"
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      {active.data && active.data.total > active.data.items.length && (
        <div className="field-hint">En öncelikli {active.data.items.length} etkin uyarı listeleniyor.</div>
      )}
      {!active.data ? (
        active.isLoading && <Loading />
      ) : rows.length === 0 ? (
        <Empty title="Eklenecek uyarı yok" />
      ) : (
        <ul className="wb-picker">
          {rows.map((alert) => (
            <li key={alert.id}>
              <label>
                <input
                  type="checkbox"
                  checked={chosen.includes(alert.id)}
                  onChange={() =>
                    setChosen((ids) => (ids.includes(alert.id) ? ids.filter((id) => id !== alert.id) : [...ids, alert.id]))
                  }
                />
                <span className="wb-grow">
                  <span className="cell-title">{alert.title}</span>
                  <span className="cell-sub" style={{ display: "block" }}>
                    {alert.hostname} · {formatDateTime(alert.last_seen)}
                  </span>
                </span>
                <SeverityBadge severity={alert.severity} />
              </label>
            </li>
          ))}
        </ul>
      )}
    </Drawer>
  );
}

function CloseCase({ item }: { item: CaseDetail }) {
  const [resolution, setResolution] = useState("");
  const update = useCaseMutation(
    (changes: CaseChanges) => workbenchApi.updateCase(item.id, changes),
    () => setResolution(""),
  );

  if (item.status === "closed") {
    return (
      <Card title="Sonuç">
        <p className="wb-prose">{item.resolution}</p>
        <div className="cell-sub">
          {item.closed_by} · {formatDateTime(item.closed_at)}
        </div>
        <div className="wb-actions no-print">
          <ErrorNotice error={update.error} />
          <button className="btn" disabled={update.isPending} onClick={() => update.mutate({ status: "open" })}>
            Yeniden aç
          </button>
        </div>
      </Card>
    );
  }
  return (
    <Card title="Vakayı kapat" className="no-print">
      <form
        className="wb-form"
        onSubmit={(event) => {
          event.preventDefault();
          update.mutate({ status: "closed", resolution });
        }}
      >
        <ErrorNotice error={update.error} />
        {item.active_alerts > 0 && (
          <div className="notice">
            Bu vakada {item.active_alerts} etkin uyarı var. Vakayı kapatmak uyarıları kapatmaz.
          </div>
        )}
        <label className="field">
          <span className="field-label">Sonuç açıklaması</span>
          <textarea className="input" rows={3} value={resolution} maxLength={4000} onChange={(event) => setResolution(event.target.value)} />
        </label>
        <div className="wb-actions">
          {item.status === "open" ? (
            <button className="btn" type="button" disabled={update.isPending} onClick={() => update.mutate({ status: "investigating" })}>
              İncelemeye al
            </button>
          ) : (
            <button className="btn" type="button" disabled={update.isPending} onClick={() => update.mutate({ status: "open" })}>
              Açık durumuna döndür
            </button>
          )}
          <button className="btn primary" type="submit" disabled={update.isPending || !resolution.trim()}>
            Kapat
          </button>
        </div>
      </form>
    </Card>
  );
}

function Notes({ item }: { item: CaseDetail }) {
  const { isAdmin } = useAuth();
  const [text, setText] = useState("");
  const add = useCaseMutation(
    (value: string) => workbenchApi.addCaseNote(item.id, value),
    () => setText(""),
  );
  return (
    <Card title="Notlar">
      {item.notes.length === 0 ? (
        <Empty title="Not yok" />
      ) : (
        <ul className="wb-notes">
          {item.notes.map((note) => (
            <li key={note.id}>
              <div className="cell-sub">
                {note.username} · {formatDateTime(note.ts)}
              </div>
              <div className="wb-prose" style={{ marginBottom: 0 }}>{note.text}</div>
            </li>
          ))}
        </ul>
      )}
      {isAdmin && (
        <form
          className="wb-form no-print"
          onSubmit={(event) => {
            event.preventDefault();
            add.mutate(text);
          }}
        >
          <ErrorNotice error={add.error} />
          <textarea className="input" rows={3} value={text} maxLength={2000} aria-label="Yeni not" placeholder="İnceleme notu" onChange={(event) => setText(event.target.value)} />
          <div className="wb-actions">
            <button className="btn" type="submit" disabled={add.isPending || !text.trim()}>
              Not ekle
            </button>
          </div>
        </form>
      )}
    </Card>
  );
}

function CaseView({ item }: { item: CaseDetail }) {
  const { isAdmin } = useAuth();
  const [editing, setEditing] = useState(false);
  const [picking, setPicking] = useState(false);
  const remove = useCaseMutation((alertId: number) => workbenchApi.removeCaseAlert(item.id, alertId));

  return (
    <div className="report">
      <PageHeader
        breadcrumb={<Link to="/cases">Vakalar</Link>}
        title={item.title}
        subtitle={`Vaka #${item.id} · ${item.created_by} tarafından ${formatDateTime(item.created_at)} tarihinde açıldı`}
        actions={
          <>
            {isAdmin && (
              <button className="btn" onClick={() => setEditing(true)}>
                Düzenle
              </button>
            )}
            {isAdmin && <MergeCase item={item} />}
            <DownloadButton title="Özet, zaman çizelgesi, uyarılar, görevler ve deliller tek belgede" run={() => estateApi.exportCase(item.id, "md")}>
              Markdown
            </DownloadButton>
            <DownloadButton run={() => estateApi.exportCase(item.id, "json")}>JSON</DownloadButton>
            <button className="btn primary" onClick={() => window.print()}>
              <Printer size={15} /> Yazdır / PDF
            </button>
          </>
        }
      />
      <div className="stack">
        <Card>
          <div className="row" style={{ marginBottom: 12, flexWrap: "wrap" }}>
            <SeverityBadge severity={item.severity} />
            <CaseStatusBadge status={item.status} />
          </div>
          {item.description && <p className="wb-prose">{item.description}</p>}
          <dl className="dl">
            <dt>Sorumlu</dt>
            <dd>{item.owner ?? "Atanmamış"}</dd>
            <dt>Bilgisayarlar</dt>
            <dd>
              {item.hosts.length === 0
                ? "-"
                : item.hosts.map((host, index) => (
                    <span key={host.host_id}>
                      {index > 0 && ", "}
                      <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                    </span>
                  ))}
            </dd>
            <dt>İlk görülme</dt>
            <dd className="num">{formatDateTime(item.first_seen)}</dd>
            <dt>Son görülme</dt>
            <dd className="num">{formatDateTime(item.last_seen)}</dd>
            <dt>Son güncelleme</dt>
            <dd className="num">{formatDateTime(item.updated_at)}</dd>
          </dl>
        </Card>

        <Card
          title={`Uyarılar (${item.alert_count})`}
          note={item.truncated ? `İlk ${item.alerts.length} uyarı gösteriliyor.` : undefined}
          flush
          actions={
            isAdmin && (
              <button className="btn small no-print" onClick={() => setPicking(true)}>
                Uyarı ekle
              </button>
            )
          }
        >
          <ErrorNotice error={remove.error} />
          {item.alerts.length === 0 ? (
            <Empty title="Bu vakada uyarı yok" />
          ) : (
            <div className="table-wrap">
              <table className="table wb-case-alerts">
                <thead>
                  <tr>
                    <th>Uyarı</th>
                    <th>Bilgisayar</th>
                    <th>Önem</th>
                    <th>Durum</th>
                    <th>İlk görülme</th>
                    {isAdmin && <th className="no-print" aria-label="İşlemler" />}
                  </tr>
                </thead>
                <tbody>
                  {item.alerts.map((alert) => (
                    <tr key={alert.id}>
                      <td className="wb-wrap">
                        <Link to={`/alerts/${alert.id}/report`} className="cell-title">
                          {alert.title}
                        </Link>
                        <div className="cell-sub mono">{alert.rule_key}</div>
                      </td>
                      <td>
                        <Link to={`/hosts/${alert.host_id}`}>{alert.hostname ?? alert.host_id}</Link>
                      </td>
                      <td>
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td>
                        <StatusBadge status={alert.status} />
                      </td>
                      <td className="num">{formatDateTime(alert.first_seen)}</td>
                      {isAdmin && (
                        <td className="right no-print">
                          <button className="btn small" disabled={remove.isPending} onClick={() => remove.mutate(alert.id)}>
                            Çıkar
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <CaseTasks item={item} />
        <CaseEvidence item={item} />
        <Notes item={item} />
        {isAdmin ? (
          <CloseCase item={item} />
        ) : (
          item.status === "closed" && (
            <Card title="Sonuç">
              <p className="wb-prose">{item.resolution}</p>
              <div className="cell-sub">
                {item.closed_by} · {formatDateTime(item.closed_at)}
              </div>
            </Card>
          )
        )}
        <CaseReview key={item.review?.updated_at} item={item} />
      </div>
      {editing && <EditCase item={item} onClose={() => setEditing(false)} />}
      {picking && <AlertPicker item={item} onClose={() => setPicking(false)} />}
    </div>
  );
}

export function CaseDetailPage() {
  const { id = "" } = useParams();
  const caseId = Number(id);
  const valid = Number.isInteger(caseId) && caseId > 0;
  const item = useQuery({
    queryKey: ["cases", "detail", caseId],
    queryFn: () => workbenchApi.case(caseId),
    enabled: valid,
    refetchInterval: 30_000,
  });
  if (!valid) return <Empty title="Vaka bulunamadı"><Link to="/cases">Vakalara dön</Link></Empty>;
  if (!item.data) return item.error ? <ErrorNotice error={item.error} /> : <Loading />;
  return <CaseView key={item.data.id} item={item.data} />;
}
