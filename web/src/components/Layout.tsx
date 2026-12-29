import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  BadgeCheck,
  Bell,
  Boxes,
  Briefcase,
  CalendarClock,
  ChartNoAxesCombined,
  CircleHelp,
  ClipboardCheck,
  ClipboardList,
  Crosshair,
  FileBarChart,
  Fingerprint,
  GitCompareArrows,
  Grid3x3,
  HardDrive,
  LayoutDashboard,
  LayoutGrid,
  LogOut,
  Monitor,
  Moon,
  Package,
  Presentation,
  Radio,
  ScrollText,
  TextSearch,
  Search,
  ShieldCheck,
  Settings,
  Sun,
  Timer,
  Usb,
  Workflow,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { api, type Overview, type SystemInfo } from "../lib/api";
import { useAuth } from "../lib/auth";
import { setZoneName } from "../lib/governance";
import { useLiveUpdates } from "../lib/live";
import { CommandPalette } from "./CommandPalette";
import { KeyboardShortcuts } from "./Governance";
import { DesktopNotifyButton, LiveToasts } from "./LiveToasts";
import { AnnouncementBar } from "./Team";
import "../pages/Ops.css";

const THEME_KEY = "sentinel.theme";

export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path
        d="M16 4l9 3.400v7.400c0 5.600-3.700 9.700-9 11.800-5.300-2.100-9-6.200-9-11.800V7.400z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M11.500 16h2.800l1.700-3.400 2.200 6.800 1.700-3.400h2.600"
        fill="none"
        stroke="#4d9bf0"
        strokeWidth="1.800"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function useTheme() {
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    localStorage.getItem(THEME_KEY) === "dark" ? "dark" : "light",
  );
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);
  return [theme, () => setTheme((current) => (current === "dark" ? "light" : "dark"))] as const;
}

export function Layout() {
  const { user, isAdmin, logout } = useAuth();
  const live = useLiveUpdates(Boolean(user));
  const [theme, toggleTheme] = useTheme();
  const [searching, setSearching] = useState(false);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setSearching((current) => !current);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const overview = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<Overview>("/overview"),
    refetchInterval: 30_000,
  });
  const system = useQuery({ queryKey: ["system"], queryFn: () => api.get<SystemInfo>("/system"), staleTime: 60_000 });
  setZoneName(system.data?.timezone ?? "");
  const openAlerts = overview.data?.alerts.total ?? 0;

  const initials = (user?.full_name || user?.username || "?")
    .split(" ")
    .map((part) => part[0])
    .slice(0, 2)
    .join("")
    .toLocaleUpperCase("tr-TR");

  const link = ({ isActive }: { isActive: boolean }) => `nav-link ${isActive ? "active" : ""}`;

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <span className="brand-name">SENTINEL</span>
        </div>
        <nav className="nav">
          <div className="nav-label">İzleme</div>
          <NavLink to="/" end className={link}>
            <LayoutDashboard size={17} /> Genel Bakış
          </NavLink>
          <NavLink to="/live" className={link}>
            <Radio size={17} /> Canlı Akış
          </NavLink>
          <NavLink to="/wall" className={link}>
            <LayoutGrid size={17} /> Canlı Duvar
          </NavLink>
          <NavLink to="/hosts" className={link}>
            <Monitor size={17} /> Bilgisayarlar
          </NavLink>
          <NavLink to="/pulse" className={link}>
            <Activity size={17} /> Filo Nabzı
          </NavLink>
          <NavLink to="/capacity" className={link}>
            <HardDrive size={17} /> Kapasite
          </NavLink>
          <NavLink to="/changes" className={link}>
            <GitCompareArrows size={17} /> Değişiklik İzleme
          </NavLink>
          <NavLink to="/estate" className={link}>
            <Boxes size={17} /> Varlıklar
          </NavLink>
          <NavLink to="/alerts" className={link}>
            <Bell size={17} /> Uyarılar
            {openAlerts > 0 && <span className="nav-count">{openAlerts}</span>}
          </NavLink>
          <NavLink to="/events" end className={link}>
            <ScrollText size={17} /> Olay Kayıtları
          </NavLink>
          <NavLink to="/events/search" className={link}>
            <TextSearch size={17} /> Akıllı Arama
          </NavLink>
          <div className="nav-label">İnceleme</div>
          <NavLink to="/cases" className={link}>
            <Briefcase size={17} /> Vakalar
          </NavLink>
          <NavLink to="/hunt" className={link}>
            <Crosshair size={17} /> Tehdit Avı
          </NavLink>
          <NavLink to="/trace" className={link}>
            <Fingerprint size={17} /> İz Sürme
          </NavLink>
          <NavLink to="/assets" className={link}>
            <Usb size={17} /> Aygıt ve Dosya
          </NavLink>
          <NavLink to="/software" className={link}>
            <Package size={17} /> Yazılım Envanteri
          </NavLink>
          <NavLink to="/activity" className={link}>
            <CalendarClock size={17} /> Etkinlik
          </NavLink>
          <NavLink to="/insights" className={link}>
            <ChartNoAxesCombined size={17} /> Analiz
          </NavLink>
          <div className="nav-label">Yönetim</div>
          <NavLink to="/rules" className={link}>
            <ShieldCheck size={17} /> Tespit Kuralları
          </NavLink>
          <NavLink to="/automation" className={link}>
            <Workflow size={17} /> Otomasyon
          </NavLink>
          <NavLink to="/sla" className={link}>
            <Timer size={17} /> Müdahale Hedefleri
          </NavLink>
          <NavLink to="/compliance" className={link}>
            <BadgeCheck size={17} /> Uyumluluk
          </NavLink>
          <NavLink to="/mitre" className={link}>
            <Grid3x3 size={17} /> ATT&amp;CK Matrisi
          </NavLink>
          <NavLink to="/executive" className={link}>
            <Presentation size={17} /> Yönetici Özeti
          </NavLink>
          <NavLink to="/reports" className={link}>
            <FileBarChart size={17} /> Raporlar
          </NavLink>
          <NavLink to="/handover" className={link}>
            <ClipboardList size={17} /> Vardiya Devri
          </NavLink>
          {isAdmin && (
            <NavLink to="/readiness" className={link}>
              <ClipboardCheck size={17} /> Kurulum Denetimi
            </NavLink>
          )}
          <NavLink to="/settings" className={link}>
            <Settings size={17} /> Ayarlar
          </NavLink>
          <NavLink to="/help" className={link}>
            <CircleHelp size={17} /> Yardım
          </NavLink>
        </nav>
        <div className="sidebar-footer">
          Sürüm {system.data?.version ?? "-"} ·{" "}
          <a href="/licenses.txt" target="_blank" rel="noreferrer">
            Lisanslar
          </a>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <span className="topbar-title">Merkezi Sistem İzleme ve Güvenlik Platformu</span>
          <span className="topbar-spacer" />
          <button className="btn palette-trigger" onClick={() => setSearching(true)} title="Hızlı arama">
            <Search size={15} /> Ara <kbd>Ctrl K</kbd>
          </button>
          <span className="live" title="Sunucu ile anlık veri bağlantısı">
            <span className={`dot ${live ? "good" : "info"}`} />
            {live ? "Canlı veri akışı" : "Bağlantı bekleniyor"}
          </span>
          <DesktopNotifyButton />
          <button
            className="btn icon"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "Açık temaya geç" : "Koyu temaya geç"}
            title={theme === "dark" ? "Açık tema" : "Koyu tema"}
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
          <div className="user-chip">
            <span className="avatar">{initials}</span>
            <div>
              <div className="user-name">{user?.full_name || user?.username}</div>
              <div className="user-role">{user?.role === "admin" ? "Yönetici" : "İzleyici"}</div>
            </div>
            <button className="btn icon" onClick={logout} aria-label="Oturumu kapat" title="Oturumu kapat">
              <LogOut size={16} />
            </button>
          </div>
        </header>
        <main className="content">
          <div className="page">
            <AnnouncementBar />
            {user?.must_enable_2fa && (
              <div className="notice error" role="alert" style={{ marginBottom: 16 }}>
                Yöneticilerde iki adımlı doğrulama zorunlu. Açana kadar yalnızca görüntüleme yapabilirsiniz.{" "}
                <Link to="/settings?tab=account">Şimdi aç</Link>
              </div>
            )}
            <Outlet />
          </div>
        </main>
        <LiveToasts />
        <KeyboardShortcuts />
        <CommandPalette open={searching} onClose={() => setSearching(false)} />
      </div>
    </div>
  );
}
