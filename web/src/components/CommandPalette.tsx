import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, type SearchResults } from "../lib/api";
import { SEVERITY_LABEL } from "../lib/format";

const PAGES: [string, string][] = [
  ["/", "Genel Bakış"],
  ["/live", "Canlı Akış"],
  ["/wall", "Canlı Duvar"],
  ["/hosts", "Bilgisayarlar"],
  ["/pulse", "Filo Nabzı"],
  ["/capacity", "Kapasite ve Erişilebilirlik"],
  ["/changes", "Değişiklik İzleme"],
  ["/alerts", "Uyarılar"],
  ["/events", "Olay Kayıtları"],
  ["/events/search", "Akıllı Arama"],
  ["/hunt", "Tehdit Avı"],
  ["/cases", "Vakalar"],
  ["/trace", "İz Sürme"],
  ["/assets", "Aygıt ve Dosya İzleme"],
  ["/software", "Yazılım Envanteri"],
  ["/activity", "Etkinlik ve Kesintiler"],
  ["/insights", "Analiz"],
  ["/rules", "Tespit Kuralları"],
  ["/automation", "Otomasyon"],
  ["/sla", "Müdahale Hedefleri"],
  ["/compliance", "Uyumluluk"],
  ["/mitre", "ATT&CK Matrisi"],
  ["/executive", "Yönetici Özeti"],
  ["/reports", "Raporlar"],
  ["/handover", "Vardiya Devri"],
  ["/readiness", "Kurulum Denetimi"],
  ["/settings", "Ayarlar"],
  ["/help", "Yardım"],
];

interface Item {
  key: string;
  group: string;
  title: string;
  hint?: string;
  dot?: string;
  to: string;
}

/** Quick search over pages, hosts, active alerts and rules. Opened with Ctrl+K or ⌘K. */
export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [text, setText] = useState("");
  const [term, setTerm] = useState("");
  const [active, setActive] = useState(0);

  useEffect(() => {
    if (open) {
      setText("");
      setTerm("");
      setActive(0);
    }
  }, [open]);
  // The server is asked once typing pauses, not for every key.
  useEffect(() => {
    const timer = window.setTimeout(() => setTerm(text.trim()), 180);
    return () => window.clearTimeout(timer);
  }, [text]);

  const found = useQuery({
    queryKey: ["search", term],
    queryFn: () => api.get<SearchResults>(`/search?q=${encodeURIComponent(term)}`),
    enabled: open && term.length >= 2,
    staleTime: 5_000,
  });

  const items = useMemo(() => {
    const needle = text.trim().toLocaleLowerCase("tr");
    const list: Item[] = PAGES.filter(([, title]) => title.toLocaleLowerCase("tr").includes(needle)).map(([to, title]) => ({
      key: `p${to}`,
      group: "Sayfalar",
      title,
      to,
    }));
    const data = term.length >= 2 ? found.data : undefined;
    for (const host of data?.hosts ?? []) {
      list.push({ key: `h${host.id}`, group: "Bilgisayarlar", title: host.name, hint: [host.ip_address, host.os_name].filter(Boolean).join(" · "), to: `/hosts/${host.id}` });
    }
    for (const alert of data?.alerts ?? []) {
      list.push({ key: `a${alert.id}`, group: "Etkin uyarılar", title: alert.title, hint: `${alert.hostname} · ${SEVERITY_LABEL[alert.severity]}`, dot: alert.severity, to: `/alerts/${alert.id}/report` });
    }
    for (const rule of data?.rules ?? []) {
      list.push({ key: `r${rule.key}`, group: "Kurallar", title: rule.title, hint: rule.key, dot: rule.severity, to: "/rules" });
    }
    return list;
  }, [text, term, found.data]);

  useEffect(() => setActive((current) => Math.min(current, Math.max(0, items.length - 1))), [items.length]);

  if (!open) return null;
  const go = (item: Item | undefined) => {
    if (!item) return;
    onClose();
    navigate(item.to);
  };
  const onKey = (event: React.KeyboardEvent) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActive((current) => (items.length ? (current + step + items.length) % items.length : 0));
    } else if (event.key === "Enter") {
      go(items[active]);
    } else if (event.key === "Escape") {
      onClose();
    }
  };

  return (
    <div className="palette-backdrop" onMouseDown={onClose}>
      <div className="palette" role="dialog" aria-label="Hızlı arama" onMouseDown={(event) => event.stopPropagation()}>
        <div className="palette-input">
          <Search size={16} />
          <input
            autoFocus
            value={text}
            onChange={(event) => setText(event.target.value)}
            onKeyDown={onKey}
            placeholder="Sayfa, bilgisayar, IP adresi, uyarı veya kural"
            aria-label="Ara"
          />
          <kbd>Esc</kbd>
        </div>
        <div className="palette-list" role="listbox">
          {items.length === 0 && <div className="palette-empty">{found.isFetching ? "Aranıyor…" : "Sonuç yok"}</div>}
          {items.map((item, index) => (
            <div key={item.key}>
              {(index === 0 || items[index - 1].group !== item.group) && <div className="palette-group">{item.group}</div>}
              <button
                role="option"
                aria-selected={index === active}
                className={`palette-item ${index === active ? "active" : ""}`}
                onMouseEnter={() => setActive(index)}
                onClick={() => go(item)}
              >
                {item.dot && <span className={`dot ${item.dot}`} />}
                <span className="truncate">{item.title}</span>
                {item.hint && <span className="palette-hint truncate">{item.hint}</span>}
              </button>
            </div>
          ))}
        </div>
        <div className="palette-foot">↑ ↓ ile gezin · Enter ile aç · En az iki harfle bilgisayar, uyarı ve kural aranır</div>
      </div>
    </div>
  );
}
