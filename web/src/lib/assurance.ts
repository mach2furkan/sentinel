/** Types, calls and texts of the software policy, the audit seal, the access policy and personal data. */
import type { AuditVerification, User } from "./api";
import type { HostRef, CaseSeverity } from "./workbenchApi";

export type SoftwareRuleKind = "forbidden" | "minimum";

export interface SoftwareRuleInput {
  kind: SoftwareRuleKind;
  pattern: string;
  minimum: string;
  severity: CaseSeverity;
  note: string;
  enabled: boolean;
}

export interface SoftwareRule extends SoftwareRuleInput {
  id: number;
  created_by: string;
  created_at: string;
  host_count: number;
  hosts: (HostRef & { programs: { name: string; version: string }[] })[];
}

export interface Seal {
  format: 1;
  created_at?: string;
  last_id: number;
  entries: number;
  head: string;
}

export interface SealCheck {
  valid: boolean;
  problem: "missing" | "changed" | "count" | "chain" | null;
  covered: number;
  added: number;
  sealed_at: string | null;
  chain: AuditVerification;
}

export interface AccessPolicy {
  min_length: number;
  mixed: boolean;
  block_common: boolean;
  admin_2fa: boolean;
}

export interface PrivacyEntry {
  title: string;
  data: string;
  purpose: string;
  retention: string;
  records: number;
}

export type AccountUser = User & { must_enable_2fa?: boolean };

/** What the policy asks of a new password, as the hint under the field. */
export function passwordHint(policy: AccessPolicy | undefined): string {
  const length = policy?.min_length ?? 8;
  return `En az ${length} karakter${policy?.mixed ? "; küçük harf, büyük harf, rakam ve simgeden en az üçü" : ""}`;
}

/** The seal a file holds, or null when it is something else. */
export function readSeal(text: string): Seal | null {
  try {
    const value = JSON.parse(text) as Partial<Seal> | null;
    const whole = (item: unknown) => Number.isInteger(item) && (item as number) > 0;
    if (value?.format !== 1 || !whole(value.last_id) || !whole(value.entries)) return null;
    if (typeof value.head !== "string" || !/^[0-9a-f]{64}$/.test(value.head)) return null;
    return { format: 1, last_id: value.last_id!, entries: value.entries!, head: value.head };
  } catch {
    return null;
  }
}

const SEAL_PROBLEM: Record<NonNullable<SealCheck["problem"]>, string> = {
  missing: "mühürlenen son kayıt artık yok; kayıtlar sondan silinmiş",
  changed: "mühürlenen kaydın yerinde başka bir içerik var; kayıtlar yeniden yazılmış",
  count: "mühürden önceki kayıtların sayısı değişmiş",
  chain: "kayıt zinciri bozuk",
};

/** The result of comparing the log with a seal, as a sentence. */
export function sealVerdict(result: SealCheck): string {
  if (result.problem) return `Mühürle uyuşmuyor: ${SEAL_PROBLEM[result.problem]}.`;
  const added = result.added ? ` Mühürden sonra ${result.added} kayıt eklendi.` : "";
  return `Mühürle uyuşuyor: mühürlenen ${result.covered} kayıt olduğu gibi duruyor.${added}`;
}
