"""Ranked retrieval over event records: text analysis, an inverted index, BM25 and TF-IDF cosine similarity.

Everything here is a pure function of the given texts, without a database and without third party packages, so the
experiment in experiments/evaluate_retrieval.py measures exactly the code the server runs. The theory is in chapter
4.13 of the report.

Log messages mix Turkish sentences of the agent, English messages of the operating system and technical words such as
addresses, paths and account names. The analyzer therefore treats both languages alike and keeps technical words whole.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from heapq import nlargest

K1 = 1.2
B = 0.75
# A document that has only a synonym of a query word counts, but less than one with the word itself.
SYNONYM_WEIGHT = 0.5
MAX_TEXT = 2000
MAX_QUERY_TERMS = 24

STOPWORDS = frozenset("""
ve veya ile icin bir bu su o da de mi mu ne ki gibi daha cok en her olan olarak ise ya hem kadar sonra once
hangi nasil neden kim var yok tum
the a an of to in on at by for from with and or is are was were be been it its this that as not no into than then
which who what how when any all has have had
""".split())

# Groups of words with one meaning in security logs, in both languages. A query word also finds the others of its group.
CONCEPTS: tuple[str, ...] = (
    "basarisiz hatali failed failure fail unsuccessful",
    "basarili succeeded success successful accepted",
    "hata error fault",
    "uyari warning alert",
    "oturum giris session login logon signin",
    "cikis logout logoff disconnect disconnected",
    "kapandi kapatildi closed close stopped shutdown",
    "acildi baslatildi basladi opened started start startup",
    "parola sifre password passwd",
    "kimlik dogrulama authentication authenticate auth credential",
    "kullanici hesap user account",
    "yonetici root admin administrator",
    "gecersiz bilinmeyen invalid unknown illegal",
    "baglanti connection connect connected",
    "kesildi koptu reset aborted dropped",
    "reddedildi engellendi denied refused rejected blocked",
    "saldiri sizma izinsiz attack breakin intrusion attempt",
    "deneme denemesi attempt try",
    "servis hizmet service daemon",
    "kuruldu yuklendi kurulum installed install loaded setup",
    "silindi kaldirildi deleted removed remove unloading",
    "olusturuldu eklendi created added create new",
    "degisti degistirildi changed modified change",
    "guncelleme update upgrade patch",
    "paket package",
    "disk depolama storage volume",
    "bellek hafiza memory ram",
    "islemci cpu processor",
    "ag network net",
    "surucu driver",
    "cekirdek kernel",
    "dosya file",
    "gunluk kayit log record journal",
    "grup group",
    "yetki izin privilege permission sudo",
    "zaman sure timeout time",
    "asimi timeout timed",
    "sunucu server host",
    "adres address ip",
    "yedek backup",
    "yukleme upload",
    "aygit cihaz device",
    "yeniden tekrar restart reboot repeated",
    "guvenlik security",
    "duvari firewall",
    "kilitlendi locked lockout",
)

_FOLD = str.maketrans({"ı": "i", "İ": "i", "I": "i", "ø": "o", "ß": "ss", "’": "'"})
_WORD = re.compile(r"\w+(?:[.:@/\\-]+\w+)*")
_PART = re.compile(r"[^\W_]+")
_CAMEL = re.compile(r"(?<=[a-zçğıöşü])(?=[A-ZÇĞİÖŞÜ])")

_SUFFIXES = tuple(sorted({
    # Turkish, written without diacritics because the text is folded first
    *"larindan lerinden larinin lerinin larina lerine larini lerini lardan lerden larda lerde larin lerin lari leri lar ler".split(),
    *"sindan sinden sinin sina sine sini ndan nden nda nde dan den tan ten nin nun da de ta te si su in un yi yu ya ye".split(),
    *"masi mesi mak mek ma me ildi uldu ndi ndu di du ti tu i u a e".split(),
    # English
    *"ations ation ures ure ions ion ings ing ied ed es s ly".split(),
}, key=lambda suffix: (-len(suffix), suffix)))
MIN_STEM = 4


def fold(text: str) -> str:
    """Lower case without diacritics: "İşlem", "ISLEM" and "islem" become the same word."""
    text = unicodedata.normalize("NFKD", text.translate(_FOLD).lower())
    return "".join(char for char in text if not unicodedata.combining(char))


@lru_cache(maxsize=50_000)
def stem(word: str) -> str:
    """Removes at most two inflectional endings. Words with digits or signs are names, not inflected forms."""
    if not word.isalpha():
        return word
    for _ in range(2):
        for suffix in _SUFFIXES:
            if word.endswith(suffix) and len(word) - len(suffix) >= MIN_STEM:
                word = word[: -len(suffix)]
                break
        else:
            break
    return word


def words(text: str) -> list[str]:
    """The folded words of a text. "sshd.service" gives itself, "sshd" and "service"; an IP address stays whole."""
    found: list[str] = []
    for match in _WORD.finditer(text[:MAX_TEXT]):
        raw = match.group()
        whole = fold(raw)
        parts = [fold(part) for piece in _PART.findall(raw) for part in _CAMEL.split(piece)]
        if len(parts) > 1:
            found.append(whole)
            # The numbers inside an address or a version say nothing alone.
            parts = [part for part in parts if not part.isdigit()]
        found.extend(part for part in parts if len(part) > 1)
    return found


@lru_cache(maxsize=60_000)
def analyze(text: str) -> tuple[str, ...]:
    """The index terms of a text."""
    return tuple(stem(word) for word in words(text) if word not in STOPWORDS)


def _concept_table() -> dict[str, tuple[str, ...]]:
    table: dict[str, dict[str, None]] = {}
    for group in CONCEPTS:
        terms = list(dict.fromkeys(stem(word) for word in group.split()))
        for term in terms:
            table.setdefault(term, {}).update((other, None) for other in terms if other != term)
    return {term: tuple(others) for term, others in table.items()}


SYNONYMS = _concept_table()


@dataclass(slots=True)
class Hit:
    document: int
    score: float
    # Query word -> its share of the score, which is how the panel explains a rank.
    matched: dict[str, float] = field(default_factory=dict)


class TextIndex:
    """An inverted index over a fixed collection of texts."""

    def __init__(self, texts: Sequence[str]) -> None:
        self.size = len(texts)
        self.terms: list[Counter[str]] = [Counter(analyze(text)) for text in texts]
        self.lengths = [sum(terms.values()) for terms in self.terms]
        self.average_length = sum(self.lengths) / self.size if self.size else 0.0
        self.postings: dict[str, list[tuple[int, int]]] = {}
        for document, terms in enumerate(self.terms):
            for term, frequency in terms.items():
                self.postings.setdefault(term, []).append((document, frequency))
        self._norms: list[float] | None = None

    # BM25 --------------------------------------------------------------------

    def idf(self, term: str) -> float:
        """The probabilistic weight of a term, in the form that is never negative."""
        frequency = len(self.postings.get(term, ()))
        return math.log(1 + (self.size - frequency + 0.5) / (frequency + 0.5))

    def _bm25(self, term: str, k1: float, b: float) -> dict[int, float]:
        idf = self.idf(term)
        scores = {}
        for document, frequency in self.postings.get(term, ()):
            norm = k1 * (1 - b + b * self.lengths[document] / self.average_length)
            scores[document] = idf * frequency * (k1 + 1) / (frequency + norm)
        return scores

    def search(self, query: str, limit: int = 20, *, k1: float = K1, b: float = B, synonyms: bool = True) -> list[Hit]:
        """The best documents for a query. Equal scores keep the order of the collection."""
        # Shown to the user by the word that was typed, computed on its term.
        typed: dict[str, str] = {}
        for word in words(query):
            if word not in STOPWORDS:
                typed.setdefault(stem(word), word)
        hits: dict[int, Hit] = {}
        for term, word in list(typed.items())[:MAX_QUERY_TERMS]:
            best = self._bm25(term, k1, b)
            if synonyms:
                # The best synonym counts once: a group with many words must not outweigh the other query words.
                for other in SYNONYMS.get(term, ()):
                    if other in typed:
                        continue
                    for document, score in self._bm25(other, k1, b).items():
                        best[document] = max(best.get(document, 0.0), SYNONYM_WEIGHT * score)
            for document, score in best.items():
                hit = hits.setdefault(document, Hit(document, 0.0))
                hit.score += score
                hit.matched[word] = score
        return nlargest(limit, hits.values(), key=lambda hit: (hit.score, -hit.document))

    # TF-IDF and cosine -------------------------------------------------------

    def _weight(self, term: str, frequency: int) -> float:
        return (1 + math.log(frequency)) * math.log((1 + self.size) / (1 + len(self.postings.get(term, ())))) if frequency else 0.0

    def norms(self) -> list[float]:
        if self._norms is None:
            self._norms = [math.sqrt(sum(self._weight(term, n) ** 2 for term, n in terms.items())) for terms in self.terms]
        return self._norms

    def similar(self, text: str, limit: int = 10, *, minimum: float = 0.0, exclude: Iterable[int] = ()) -> list[Hit]:
        """The documents whose TF-IDF vectors point in the direction of the text's (cosine similarity, 0 to 1)."""
        vector = {term: self._weight(term, n) for term, n in Counter(analyze(text)).items()}
        length = math.sqrt(sum(weight ** 2 for weight in vector.values()))
        if not length:
            return []
        norms, skip = self.norms(), set(exclude)
        hits: dict[int, Hit] = {}
        for term, weight in vector.items():
            if not weight:
                continue
            for document, frequency in self.postings.get(term, ()):
                if document in skip:
                    continue
                share = weight * self._weight(term, frequency) / (length * norms[document])
                hit = hits.setdefault(document, Hit(document, 0.0))
                hit.score += share
                hit.matched[term] = share
        return nlargest(limit, (hit for hit in hits.values() if hit.score >= minimum), key=lambda hit: (hit.score, -hit.document))
