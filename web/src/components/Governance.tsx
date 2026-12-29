import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ListChecks, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { assuranceApi } from "../lib/assuranceApi";
import { useAuth } from "../lib/auth";
import { formatDateTime, formatNumber, formatPercent, formatRelative } from "../lib/format";
import { RESOLUTION_LABEL, shareTone, SHORTCUTS, shortcutFor, type Resolution } from "../lib/governance";
import { governanceApi, type Playbook } from "../lib/governanceApi";
import type { CaseDetail } from "../lib/workbenchApi";
import "../pages/Governance.css";
import { DownloadButton } from "./Assurance";
import { Card, Empty, ErrorNotice, Loading } from "./ui";

/** A share of met targets or passed checks as a bar with its figure. */
export function Share({ value }: { value: number | null }) {
  const tone = shareTone(value);
  return (
    <div className="gv-share">
      <div className="gv-bar">
        <i className={tone} style={{ width: `${value ?? 0}%` }} />
      </div>
      <b className="num">{formatPercent(value)}</b>
    </div>
  );
}

/** The steps of a response guide in the order they are taken. */
export function Guide({ playbook }: { playbook: Playbook }) {
  return (
    <ol className="gv-guide">
      {playbook.steps.map((step) => (
        <li key={step.text}>
          <span className="gv-phase">{step.phase_label}</span>
          <span>{step.text}</span>
        </li>
      ))}
    </ol>
  );
}

/** What the alert turned out to be, asked when it is closed. */
export function ResolutionSelect(props: { value: Resolution | ""; onChange: (value: Resolution | "") => void }) {
  return (
    <select
      className="select"
      value={props.value}
      onChange={(event) => props.onChange(event.target.value as Resolution | "")}
      aria-label="Kapanış nedeni"
    >
      <option value="">Neden belirtme</option>
      {Object.entries(RESOLUTION_LABEL).map(([value, label]) => (
        <option key={value} value={value}>
          {label}
        </option>
      ))}
    </select>
  );
}

export function CaseTasks({ item }: { item: CaseDetail }) {
  const { isAdmin } = useAuth();
  const client = useQueryClient();
  const [text, setText] = useState("");
  const refresh = () => client.invalidateQueries({ queryKey: ["cases"] });
  const add = useMutation({
    mutationFn: () => governanceApi.addTask(item.id, text),
    onSuccess: () => {
      setText("");
      return refresh();
    },
  });
  const guide = useMutation({ mutationFn: () => governanceApi.tasksFromPlaybook(item.id), onSuccess: refresh });
  const toggle = useMutation({
    mutationFn: ({ id, done }: { id: number; done: boolean }) => governanceApi.setTask(item.id, id, done),
    onSettled: refresh,
  });
  const remove = useMutation({ mutationFn: (id: number) => governanceApi.deleteTask(item.id, id), onSettled: refresh });
  const done = item.tasks.filter((task) => task.done).length;
  const busy = toggle.isPending || remove.isPending;

  return (
    <Card
      title="Görevler"
      note={item.tasks.length ? `${item.tasks.length} görevden ${done} tanesi tamamlandı` : undefined}
      actions={
        isAdmin && (
          <button className="btn small no-print" disabled={guide.isPending || item.alert_count === 0} onClick={() => guide.mutate()}>
            <ListChecks size={14} /> Kılavuzdan ekle
          </button>
        )
      }
    >
      <ErrorNotice error={add.error ?? guide.error ?? toggle.error ?? remove.error} />
      {item.tasks.length === 0 ? (
        <Empty title="Görev yok">Vakadaki uyarıların müdahale kılavuzlarından tek tıkla görev listesi çıkarılabilir.</Empty>
      ) : (
        <>
          <div className="gv-bar" style={{ marginBottom: 8 }}>
            <i className="good" style={{ width: `${(done * 100) / item.tasks.length}%` }} />
          </div>
          <ul className="gv-tasks">
            {item.tasks.map((task) => (
              <li key={task.id}>
                <label>
                  <input
                    type="checkbox"
                    checked={task.done}
                    disabled={!isAdmin || busy}
                    onChange={(event) => toggle.mutate({ id: task.id, done: event.target.checked })}
                  />
                  <span>
                    <span className={task.done ? "done" : ""}>{task.text}</span>
                    {task.done && (
                      <span className="cell-sub" style={{ display: "block" }}>
                        {task.done_by} · {formatDateTime(task.done_at)}
                      </span>
                    )}
                  </span>
                </label>
                {isAdmin && (
                  <button className="btn small icon no-print" disabled={busy} aria-label="Görevi sil" onClick={() => remove.mutate(task.id)}>
                    <Trash2 size={13} />
                  </button>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {isAdmin && (
        <form
          className="row no-print"
          onSubmit={(event) => {
            event.preventDefault();
            if (text.trim()) add.mutate();
          }}
        >
          <input
            className="input"
            style={{ flex: 1 }}
            value={text}
            maxLength={500}
            placeholder="Yeni görev"
            aria-label="Yeni görev"
            onChange={(event) => setText(event.target.value)}
          />
          <button className="btn" type="submit" disabled={add.isPending || !text.trim()}>
            Ekle
          </button>
        </form>
      )}
    </Card>
  );
}

/** The programs installed on one computer. */
export function HostSoftware({ hostId, hostname }: { hostId: string; hostname: string }) {
  const [term, setTerm] = useState("");
  const query = useQuery({
    queryKey: ["host", hostId, "software"],
    queryFn: () => governanceApi.hostSoftware(hostId),
    refetchInterval: 60_000,
  });
  const programs = query.data?.programs;
  const wanted = term.trim().toLowerCase();
  const shown = programs?.filter((item) => `${item.name} ${item.vendor}`.toLowerCase().includes(wanted)) ?? [];
  return (
    <Card
      title="Kurulu Yazılımlar"
      note={programs ? `${formatNumber(programs.length)} program · ${formatRelative(query.data?.ts)}` : undefined}
      actions={
        programs && (
          <div className="row">
            <DownloadButton title="CycloneDX 1.6 yazılım malzeme listesi" run={() => assuranceApi.sbom(hostId, hostname)}>
              SBOM
            </DownloadButton>
            <input className="input" value={term} placeholder="Program veya yayıncı" aria-label="Yazılım ara" onChange={(event) => setTerm(event.target.value)} />
          </div>
        )
      }
      flush
    >
      <ErrorNotice error={query.error} />
      {query.isLoading ? (
        <Loading />
      ) : !programs ? (
        !query.error && <Empty title="Yazılım listesi yok">Ajan henüz liste bildirmedi; ajan sürümü eski olabilir.</Empty>
      ) : shown.length === 0 ? (
        <Empty title="Eşleşen program yok" />
      ) : (
        <div className="table-wrap" style={{ maxHeight: 560, overflowY: "auto" }}>
          <table className="table">
            <thead>
              <tr>
                <th>Program</th>
                <th>Sürüm</th>
                <th>Yayıncı</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((item) => (
                <tr key={`${item.name} ${item.version}`}>
                  <td className="cell-title">{item.name}</td>
                  <td className="mono">{item.version || "-"}</td>
                  <td>{item.vendor || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

const isTyping = (target: EventTarget | null) =>
  target instanceof HTMLElement && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName));

/** Page shortcuts of the whole panel: g and a letter opens a page, ? shows the list. */
export function KeyboardShortcuts() {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const waiting = useRef<number | null>(null);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") return setOpen(false);
      if (event.ctrlKey || event.metaKey || event.altKey || event.repeat || isTyping(event.target)) return;
      const action = shortcutFor(event.key, waiting.current, Date.now());
      waiting.current = action?.type === "wait" ? action.since : null;
      if (action?.type === "help") setOpen((current) => !current);
      if (action?.type === "go") {
        setOpen(false);
        navigate(action.to);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);
  if (!open) return null;
  return (
    <div className="gv-overlay" onMouseDown={() => setOpen(false)}>
      <div className="gv-dialog" role="dialog" aria-modal="true" aria-label="Klavye kısayolları" onMouseDown={(event) => event.stopPropagation()}>
        <Card
          title="Klavye Kısayolları"
          actions={
            <button className="btn small" autoFocus onClick={() => setOpen(false)}>
              Kapat
            </button>
          }
        >
          <div className="gv-keys">
            {SHORTCUTS.map((item) => (
              <div key={item.key}>
                {item.title}
                <span>
                  <kbd>g</kbd> <kbd>{item.key}</kbd>
                </span>
              </div>
            ))}
            <div>
              Hızlı arama
              <span>
                <kbd>Ctrl</kbd> <kbd>K</kbd>
              </span>
            </div>
            <div>
              Bu liste
              <kbd>?</kbd>
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
