import { Bookmark, Trash2 } from "lucide-react";
import { useState } from "react";
import { useAuth } from "../lib/auth";
import { parseSaved, removeSaved, upsertSaved, type SavedSearch, type SearchState } from "../lib/inspect";

const NAME_LIMIT = 40;

/** Named event searches kept in this browser, for the signed-in user only. */
export function SavedSearches({ current, onApply }: { current: SearchState; onApply: (search: SavedSearch) => void }) {
  const { user } = useAuth();
  const key = `sentinel.searches.${user?.id}`;
  const [saved, setSaved] = useState<SavedSearch[]>(() => {
    try {
      return parseSaved(localStorage.getItem(key));
    } catch {
      return [];
    }
  });
  const [selected, setSelected] = useState("");
  const [name, setName] = useState("");
  const [storageError, setStorageError] = useState(false);

  function store(next: SavedSearch[]) {
    try {
      localStorage.setItem(key, JSON.stringify(next));
      setSaved(next);
      setStorageError(false);
    } catch {
      setStorageError(true);
    }
  }

  const trimmed = name.trim();
  const canSave = trimmed.length > 0 && trimmed.length <= NAME_LIMIT;

  return (
    <>
      <select
        className="select"
        value={selected}
        onChange={(event) => {
          const item = saved.find((entry) => entry.name === event.target.value);
          setSelected(event.target.value);
          if (item) onApply(item);
        }}
        aria-label="Kayıtlı aramalar"
        title="Aramalar bu tarayıcıda, yalnızca sizin hesabınız için saklanır"
      >
        <option value="">Kayıtlı aramalar</option>
        {saved.map((item) => (
          <option key={item.name} value={item.name}>
            {item.name}
          </option>
        ))}
      </select>
      <input
        className="input"
        style={{ width: 150 }}
        placeholder="Arama adı"
        value={name}
        maxLength={NAME_LIMIT}
        onChange={(event) => setName(event.target.value)}
        aria-label="Kaydedilecek arama adı"
      />
      <button
        className="btn"
        disabled={!canSave}
        title="Geçerli süzgeçleri bu tarayıcıya kaydet"
        onClick={() => {
          const item: SavedSearch = { ...current, name: trimmed };
          store(upsertSaved(saved, item));
          setSelected(trimmed);
          setName("");
        }}
      >
        <Bookmark size={15} /> Kaydet
      </button>
      {selected && (
        <button
          className="btn"
          onClick={() => {
            store(removeSaved(saved, selected));
            setSelected("");
          }}
        >
          <Trash2 size={15} /> Sil
        </button>
      )}
      {storageError && <p role="alert">Arama bu tarayıcıya kaydedilemedi.</p>}
    </>
  );
}
