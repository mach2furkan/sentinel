import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Wrench } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import type { HostDetail } from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatDateTime } from "../lib/format";
import { endMaintenance, getMaintenance, startMaintenance } from "../lib/respondApi";
import "../pages/Respond.css";
import { Card, Drawer, Empty, ErrorNotice, Loading } from "./ui";

const DURATIONS = [
  { hours: 1, label: "1 saat" },
  { hours: 4, label: "4 saat" },
  { hours: 8, label: "8 saat" },
  { hours: 24, label: "1 gün" },
  { hours: 72, label: "3 gün" },
];

function useRefresh() {
  const queryClient = useQueryClient();
  return () => {
    for (const key of [["host"], ["hosts"], ["alerts"], ["fleet", "maintenance"]]) queryClient.invalidateQueries({ queryKey: key });
  };
}

export function MaintenanceBadge({ host }: { host: HostDetail }) {
  if (!host.maintenance_until && host.planned_until) {
    return (
      <Link className="badge maintenance-badge" to="/automation?tab=plans" title="Tekrarlayan bakım planı">
        <Wrench size={13} /> Planlı bakımda · bitiş {formatDateTime(host.planned_until)}
      </Link>
    );
  }
  if (!host.maintenance_until) return null;
  return (
    <span className="badge maintenance-badge" title={host.maintenance_reason || undefined}>
      <Wrench size={13} /> Bakımda · bitiş {formatDateTime(host.maintenance_until)}
    </span>
  );
}

function StartDrawer({ host, onClose }: { host: HostDetail; onClose: () => void }) {
  const refresh = useRefresh();
  const [hours, setHours] = useState(4);
  const [reason, setReason] = useState("");
  const start = useMutation({
    mutationFn: () => startMaintenance(host.id, hours, reason),
    onSuccess: () => {
      refresh();
      onClose();
    },
  });
  return (
    <Drawer
      title="Bakıma Al"
      subtitle={host.display_name}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" disabled={start.isPending} onClick={() => start.mutate()}>
            Bakımı Başlat
          </button>
        </>
      }
    >
      <div className="stack">
        <ErrorNotice error={start.error} />
        <p>
          Bakım süresince bu bilgisayar yeni uyarı üretmez ve çevrimdışı sayılması uyarı açmaz. Durum bildiren açık uyarılar bir
          sonraki raporda kendiliğinden kapanır; ölçümler ve olaylar kaydedilmeye devam eder. Bakım sırasında olup biten tek
          seferlik olaylar için sonradan uyarı açılmaz. Süre dolunca bakım kendiliğinden biter.
        </p>
        <label className="field">
          <span className="field-label">Süre</span>
          <select className="select" value={hours} onChange={(event) => setHours(Number(event.target.value))}>
            {DURATIONS.map((option) => (
              <option key={option.hours} value={option.hours}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="field-label">Gerekçe</span>
          <textarea
            className="input"
            rows={3}
            maxLength={500}
            value={reason}
            placeholder="Yapılacak çalışma"
            onChange={(event) => setReason(event.target.value)}
          />
        </label>
      </div>
    </Drawer>
  );
}

/** The buttons of the host header. Rendered for administrators only. */
export function MaintenanceActions({ host }: { host: HostDetail }) {
  const refresh = useRefresh();
  const [open, setOpen] = useState(false);
  const end = useMutation({ mutationFn: () => endMaintenance(host.id), onSettled: refresh });
  return (
    <>
      {host.maintenance_until ? (
        <button
          className="btn"
          disabled={end.isPending}
          onClick={() => window.confirm(`${host.display_name} için bakım şimdi bitirilsin mi?`) && end.mutate()}
        >
          <Wrench size={14} /> Bakımı Bitir
        </button>
      ) : (
        <button className="btn" onClick={() => setOpen(true)}>
          <Wrench size={14} /> Bakıma Al
        </button>
      )}
      <ErrorNotice error={end.error} />
      {open && <StartDrawer host={host} onClose={() => setOpen(false)} />}
    </>
  );
}

/** Every computer whose maintenance window is open. */
export function MaintenanceCard() {
  const { isAdmin } = useAuth();
  const refresh = useRefresh();
  const windows = useQuery({ queryKey: ["fleet", "maintenance"], queryFn: getMaintenance, refetchInterval: 60_000 });
  const end = useMutation({ mutationFn: endMaintenance, onSettled: refresh });
  return (
    <Card
      title="Bakımdaki Bilgisayarlar"
      note="Bakım süresi dolana kadar bu bilgisayarlar uyarı üretmez. Bakım, bilgisayarın sayfasından başlatılır."
      flush
    >
      <ErrorNotice error={windows.error ?? end.error} />
      {windows.isLoading ? (
        <Loading />
      ) : !windows.data?.hosts.length ? (
        !windows.error && <Empty title="Bakımda bilgisayar yok" />
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Bilgisayar</th>
                <th>Bitiş</th>
                <th>Gerekçe</th>
                <th>Başlatan</th>
                {isAdmin && <th />}
              </tr>
            </thead>
            <tbody>
              {windows.data.hosts.map((host) => (
                <tr key={host.host_id}>
                  <td>
                    <Link to={`/hosts/${host.host_id}`}>{host.name}</Link>
                  </td>
                  <td className="num">{formatDateTime(host.until)}</td>
                  <td>{host.reason || "-"}</td>
                  <td>{host.by}</td>
                  {isAdmin && (
                    <td className="right">
                      <button className="btn small" disabled={end.isPending} onClick={() => end.mutate(host.host_id)}>
                        Bitir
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
  );
}
