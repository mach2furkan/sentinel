import { useMutation, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { useState } from "react";
import type { HostSummary } from "../lib/api";
import { MAX_TAGS, normalizeTag, suggestTags } from "../lib/workbench";
import { workbenchApi } from "../lib/workbenchApi";
import { Drawer, ErrorNotice } from "./ui";

/** Edits the tags of one host. `current` are the stored tags, `known` every tag in use. */
export function HostTags({ host, current, known, onClose }: {
  host: HostSummary;
  current: string[];
  known: string[];
  onClose: () => void;
}) {
  const client = useQueryClient();
  const [tags, setTags] = useState(current);
  const [text, setText] = useState("");
  const [invalid, setInvalid] = useState("");
  const save = useMutation({
    mutationFn: () => workbenchApi.setTags(host.id, tags),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["workbench", "tags"] });
      onClose();
    },
  });

  function add(value: string) {
    const tag = normalizeTag(value);
    if (!tag) {
      setInvalid("Etiket 1-32 karakter olmalı ve yalnızca harf, rakam, nokta, alt çizgi, tire içermeli.");
      return;
    }
    if (!tags.includes(tag) && tags.length >= MAX_TAGS) {
      setInvalid(`Bir bilgisayara en fazla ${MAX_TAGS} etiket verilebilir.`);
      return;
    }
    setTags((list) => (list.includes(tag) ? list : [...list, tag].sort()));
    setText("");
    setInvalid("");
  }

  const suggestions = suggestTags(known, tags, text);

  return (
    <Drawer
      title="Etiketler"
      subtitle={host.display_name}
      onClose={onClose}
      footer={
        <>
          <button className="btn" onClick={onClose}>
            Vazgeç
          </button>
          <button className="btn primary" disabled={save.isPending} onClick={() => save.mutate()}>
            Kaydet
          </button>
        </>
      }
    >
      <div className="stack">
        <ErrorNotice error={save.error} />
        {tags.length === 0 ? (
          <div className="muted">Bu bilgisayarda etiket yok.</div>
        ) : (
          <div className="wb-chips">
            {tags.map((tag) => (
              <span className="badge" key={tag}>
                {tag}
                <button
                  type="button"
                  className="wb-chip-remove"
                  aria-label={`${tag} etiketini kaldır`}
                  onClick={() => setTags((list) => list.filter((item) => item !== tag))}
                >
                  <X size={12} />
                </button>
              </span>
            ))}
          </div>
        )}
        <form
          className="row"
          onSubmit={(event) => {
            event.preventDefault();
            add(text);
          }}
        >
          <input
            className="input wb-grow"
            value={text}
            maxLength={32}
            placeholder="örnek: muhasebe, sunucu, kritik"
            aria-label="Yeni etiket"
            onChange={(event) => setText(event.target.value)}
          />
          <button className="btn" type="submit" disabled={!text.trim()}>
            Ekle
          </button>
        </form>
        {invalid && <div className="notice error">{invalid}</div>}
        {suggestions.length > 0 && (
          <div>
            <div className="field-label">Kullanılan etiketler</div>
            <div className="wb-chips">
              {suggestions.map((tag) => (
                <button type="button" className="btn small" key={tag} onClick={() => add(tag)}>
                  {tag}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </Drawer>
  );
}
