import { useState } from "react";
import { AlertsPanel } from "../components/AlertsPanel";
import { AlertGroups } from "../components/Team";
import { PageHeader, Segmented } from "../components/ui";

export function AlertsPage() {
  const [grouped, setGrouped] = useState(false);
  return (
    <>
      <PageHeader
        title="Uyarılar"
        subtitle={
          grouped
            ? "Etkin uyarılar, onları üreten kurala göre toplandı"
            : "Kural tabanlı ve istatistiksel analizle tespit edilen güvenlik ve performans uyarıları"
        }
        actions={
          <Segmented
            value={grouped ? "groups" : "list"}
            onChange={(value) => setGrouped(value === "groups")}
            options={[
              { value: "list", label: "Liste" },
              { value: "groups", label: "Gruplu" },
            ]}
          />
        }
      />
      {grouped ? <AlertGroups /> : <AlertsPanel />}
    </>
  );
}
