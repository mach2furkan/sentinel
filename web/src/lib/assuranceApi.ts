import { useQuery } from "@tanstack/react-query";
import { api, query } from "./api";
import type { AccessPolicy, PrivacyEntry, Seal, SealCheck, SoftwareRule, SoftwareRuleInput } from "./assurance";
import type { Delivery } from "./governanceApi";

export const assuranceApi = {
  softwareRules: () => api.get<{ rules: SoftwareRule[]; limit: number }>("/software/policy"),
  saveSoftwareRule: (id: number | null, body: SoftwareRuleInput) =>
    id === null ? api.post<{ id: number }>("/software/policy", body) : api.put<{ id: number }>(`/software/policy/${id}`, body),
  deleteSoftwareRule: (id: number) => api.delete(`/software/policy/${id}`),

  sbom: (hostId: string, hostname: string) => api.download(`/hosts/${hostId}/sbom`, `sbom-${hostname}.cdx.json`),
  layer: (measure: "rules" | "active" | "recent") => api.download(`/mitre/layer${query({ measure })}`, `sentinel-attack-${measure}.json`),
  indicators: (format: "csv" | "stix") =>
    api.download(`/automation/indicators/export${query({ format })}`, format === "csv" ? "sentinel-gostergeler.csv" : "sentinel-gostergeler.stix.json"),
  calendar: () => api.download("/automation/plans.ics", "sentinel-bakim.ics"),

  testMail: () => api.post<Delivery>("/notifications/test?channel=mail"),
  seal: () => api.post<Seal>("/audit/seal"),
  checkSeal: (seal: Seal) => api.post<SealCheck>("/audit/seal/verify", seal),

  access: () => api.get<AccessPolicy>("/settings/access"),
  saveAccess: (body: AccessPolicy) => api.put<AccessPolicy>("/settings/access", body),
  privacy: () => api.get<PrivacyEntry[]>("/privacy/inventory"),
  ownData: (username: string) => api.download("/auth/data", `sentinel-veri-${username}.json`),
  userData: (id: number, username: string) => api.download(`/users/${id}/data`, `sentinel-veri-${username}.json`),
  anonymize: (id: number) => api.post<{ replacement: string; changed: number }>(`/users/${id}/anonymize`),
};

/** The password policy; every form that asks for a new password shows it. */
export const useAccessPolicy = () => useQuery({ queryKey: ["access-policy"], queryFn: assuranceApi.access, staleTime: 60_000 }).data;
