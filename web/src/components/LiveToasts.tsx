import { BellOff, BellRing, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import type { Alert } from "../lib/api";
import { SEVERITY_LABEL } from "../lib/format";
import { ALERT_EVENT } from "../lib/live";

const VISIBLE_MS = 9000;
const MAX_TOASTS = 4;
const DESKTOP = new Set(["high", "critical"]);

function canNotify(): boolean {
  return typeof Notification !== "undefined" && Notification.permission === "granted";
}

/** Shows every alert the server opens as it happens, and passes serious ones to the desktop. */
export function LiveToasts() {
  const navigate = useNavigate();
  const [toasts, setToasts] = useState<Alert[]>([]);

  useEffect(() => {
    const onAlert = (event: Event) => {
      const alert = (event as CustomEvent<Alert>).detail;
      setToasts((current) => [alert, ...current.filter((item) => item.id !== alert.id)].slice(0, MAX_TOASTS));
      window.setTimeout(() => setToasts((current) => current.filter((item) => item.id !== alert.id)), VISIBLE_MS);
      if (DESKTOP.has(alert.severity) && canNotify() && document.hidden) {
        new Notification(`${SEVERITY_LABEL[alert.severity]}: ${alert.title}`, { body: `${alert.hostname ?? ""}\n${alert.description}`, tag: String(alert.id) });
      }
    };
    window.addEventListener(ALERT_EVENT, onAlert);
    return () => window.removeEventListener(ALERT_EVENT, onAlert);
  }, []);

  if (toasts.length === 0) return null;
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((alert) => (
        <div key={alert.id} className={`toast sev-${alert.severity}`}>
          <button className="toast-body" onClick={() => navigate(`/hosts/${alert.host_id}`)}>
            <span className="toast-title">
              <span className={`dot ${alert.severity}`} />
              {alert.title}
            </span>
            <span className="toast-meta">
              {alert.hostname} · {SEVERITY_LABEL[alert.severity]} · şimdi
            </span>
          </button>
          <button className="btn icon" aria-label="Bildirimi kapat" onClick={() => setToasts((current) => current.filter((item) => item.id !== alert.id))}>
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
}

/** Asks the browser for permission to show serious alerts while the panel is in the background. */
export function DesktopNotifyButton() {
  const supported = typeof Notification !== "undefined";
  const [permission, setPermission] = useState(supported ? Notification.permission : "denied");
  if (!supported) return null;
  const on = permission === "granted";
  return (
    <button
      className="btn icon"
      disabled={permission === "denied"}
      onClick={() => {
        if (!on) Notification.requestPermission().then(setPermission);
      }}
      aria-label={on ? "Masaüstü bildirimleri açık" : "Masaüstü bildirimlerini aç"}
      title={
        on
          ? "Yüksek ve kritik uyarılar, panel arka plandayken masaüstü bildirimi olarak gösteriliyor"
          : permission === "denied"
            ? "Tarayıcı bu site için bildirimleri engelliyor"
            : "Yüksek ve kritik uyarıları masaüstü bildirimi olarak göster"
      }
    >
      {on ? <BellRing size={16} /> : <BellOff size={16} />}
    </button>
  );
}
