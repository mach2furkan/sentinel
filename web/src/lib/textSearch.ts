import type { EventRow, Severity } from "./api";

export interface Scope {
  records: number;
  documents: number;
  limited: boolean;
}

export interface SearchHit extends EventRow {
  score: number;
  count: number;
  hosts: number;
  matched: { word: string; score: number }[];
}

export interface SearchAnswer extends Scope {
  took_ms: number;
  items: SearchHit[];
}

export interface SimilarAnswer extends Scope {
  identical: number;
  items: SearchHit[];
}

export interface PatternRow {
  pattern: string;
  count: number;
  hosts: number;
  surprise: number;
  severity: Severity;
  first: string;
  last: string;
  new: boolean;
  event_id: number;
  example: string;
}

export interface PatternAnswer extends Scope {
  patterns: number;
  items: PatternRow[];
}

/** What was searched, in one line. */
export function scopeText(scope: Scope): string {
  const count = (value: number) => value.toLocaleString("tr-TR");
  const text = `${count(scope.records)} kayıt, ${count(scope.documents)} farklı metin`;
  return scope.limited ? `En yeni ${text}` : text;
}

/** The parts of a pattern, with the places that vary marked. */
export function patternParts(pattern: string): { text: string; variable: boolean }[] {
  return pattern
    .split("<*>")
    .flatMap((text, index) => [...(index ? [{ text: "•••", variable: true }] : []), ...(text ? [{ text, variable: false }] : [])]);
}

/** A score as a share of the best one, for the bar beside it. */
export function share(score: number, best: number): number {
  return best > 0 ? Math.max(0, Math.min(100, Math.round((score / best) * 100))) : 0;
}
