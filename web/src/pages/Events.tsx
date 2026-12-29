import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { EventsPanel } from "../components/EventsPanel";
import { PageHeader } from "../components/ui";
import { api, type SystemInfo } from "../lib/api";

export function EventsPage() {
  const system = useQuery({ queryKey: ["system"], queryFn: () => api.get<SystemInfo>("/system"), staleTime: 60_000 });
  return (
    <>
      <PageHeader
        title="Olay Kayıtları"
        subtitle="Tüm bilgisayarlardan toplanan merkezi olay ve denetim kayıtları"
        actions={
          system.data?.kibana_url && (
            <a className="btn" href={system.data.kibana_url} target="_blank" rel="noreferrer">
              <ExternalLink size={14} /> Kibana'da İncele
            </a>
          )
        }
      />
      <EventsPanel />
    </>
  );
}
