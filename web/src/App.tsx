import { Pulse } from "./pages/Pulse";
import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Loading } from "./components/ui";
import { useAuth } from "./lib/auth";
import { ActivityPage } from "./pages/Activity";
import { AlertsPage } from "./pages/Alerts";
import { AssetsPage } from "./pages/Assets";
import { AutomationPage } from "./pages/Automation";
import { CapacityPage } from "./pages/Capacity";
import { CaseDetailPage } from "./pages/CaseDetail";
import { CasesPage } from "./pages/Cases";
import { ChangesPage } from "./pages/Changes";
import { CompliancePage } from "./pages/Compliance";
import { EventContextPage } from "./pages/EventContext";
import { EventsPage } from "./pages/Events";
import { EventSearchPage } from "./pages/EventSearch";
import { ExecutivePage } from "./pages/Executive";
import { HandoverPage } from "./pages/Handover";
import { HelpPage } from "./pages/Help";
import { HostDetailPage } from "./pages/HostDetail";
import { HostReportPage } from "./pages/HostReport";
import { HostsPage } from "./pages/Hosts";
import { HuntPage } from "./pages/Hunt";
import { LivePage } from "./pages/Live";
import { IncidentReportPage } from "./pages/IncidentReport";
import { InsightsPage } from "./pages/Insights";
import { LoginPage } from "./pages/Login";
import { MitrePage } from "./pages/Mitre";
import { OverviewPage } from "./pages/Overview";
import { ReadinessPage } from "./pages/Readiness";
import { ReportsPage } from "./pages/Reports";
import { RulesPage } from "./pages/Rules";
import { SettingsPage } from "./pages/Settings";
import { SlaPage } from "./pages/Sla";
import { SoftwarePage } from "./pages/Software";
import { EstatePage } from "./pages/Estate";
import { TracePage } from "./pages/Trace";
import { WallPage } from "./pages/Wall";

export function App() {
  const { user, loading } = useAuth();

  if (loading) return <Loading />;
  if (!user) return <LoginPage />;

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="pulse" element={<Pulse />} />
        <Route path="live" element={<LivePage />} />
        <Route path="wall" element={<WallPage />} />
        <Route path="capacity" element={<CapacityPage />} />
        <Route path="changes" element={<ChangesPage />} />
        <Route path="hosts" element={<HostsPage />} />
        <Route path="hosts/:hostId" element={<HostDetailPage />} />
        <Route path="hosts/:hostId/report" element={<HostReportPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="events/search" element={<EventSearchPage />} />
        <Route path="events/context" element={<EventContextPage />} />
        <Route path="hunt" element={<HuntPage />} />
        <Route path="insights" element={<InsightsPage />} />
        <Route path="alerts/:id/report" element={<IncidentReportPage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="mitre" element={<MitrePage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="cases" element={<CasesPage />} />
        <Route path="cases/:id" element={<CaseDetailPage />} />
        <Route path="trace" element={<TracePage />} />
        <Route path="estate" element={<EstatePage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="activity" element={<ActivityPage />} />
        <Route path="handover" element={<HandoverPage />} />
        <Route path="automation" element={<AutomationPage />} />
        <Route path="sla" element={<SlaPage />} />
        <Route path="compliance" element={<CompliancePage />} />
        <Route path="executive" element={<ExecutivePage />} />
        <Route path="software" element={<SoftwarePage />} />
        <Route path="readiness" element={<ReadinessPage />} />
        <Route path="help" element={<HelpPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
