"""Olay kayıtlarında arama, benzer kayıt bulma ve kalıp çıkarmanın etiketli gerçek günlüklerle değerlendirilmesi.

Veri, LogHub derlemesinin OpenSSH, Linux ve Windows örnekleridir (experiments/data/loghub, her biri 2000 satır). Her
satırın hangi yazdırma deyiminden geldiği elle etiketlenmiştir. Üç deney çalıştırılır ve sunucunun kullandığı kod
(server/app/textsearch.py, server/app/logpatterns.py) doğrudan çağrılır:

  1. Arama: 20 bilgi ihtiyacı, her biri İngilizce ve Türkçe sorguyla. Panelin önceki araması (alt dize), TF-IDF ve BM25
     karşılaştırılır; ölçütler MAP, nDCG@10 ve P@10, fark için eşleştirilmiş rastgeleleştirme sınaması.
  2. Benzer kayıt: bir kayda en çok benzeyen kayıtların aynı deyimden gelme oranı.
  3. Kalıp çıkarma: gruplama doğruluğu ve ikili F1, benzerlik eşiğine göre.

Çalıştırma (depo kök dizininden):

    python experiments/evaluate_retrieval.py

Sonuçlar experiments/results/retrieval.json dosyasına, grafikler docs/figures dizinine yazılır. Veritabanı gerekmez;
yaklaşık yarım dakika sürer. Süre ölçümleri dışında aynı komut aynı sonuçları üretir.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import statistics
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import logpatterns, textsearch  # noqa: E402

DATA = ROOT / "experiments" / "data" / "loghub"
RESULTS_FILE = ROOT / "experiments" / "results" / "retrieval.json"
SOURCES = ("openssh", "linux", "windows")
THRESHOLDS = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8)

# English query, Turkish query, relevant statements: 2 answers the need, 1 is related to it.
# Written before the first run and not changed afterwards.
NEEDS: tuple[tuple[str, str, dict[str, dict[str, int]]], ...] = (
    ("failed password", "hatalı parola denemesi",
     {"openssh": {"E9": 2, "E10": 2, "E14": 2, "E8": 1, "E19": 1, "E20": 1}}),
    ("login attempt with invalid user", "geçersiz kullanıcı ile giriş denemesi",
     {"openssh": {"E8": 2, "E10": 2, "E12": 2, "E13": 2, "E21": 1}, "linux": {"E27": 1}}),
    ("successful login", "başarılı oturum açma",
     {"openssh": {"E1": 2, "E23": 2}, "linux": {"E102": 2, "E103": 2, "E91": 2, "E9": 1}}),
    ("session closed", "oturum kapandı", {"openssh": {"E22": 2}, "linux": {"E101": 2}}),
    ("break-in attempt", "izinsiz giriş saldırısı", {"openssh": {"E27": 2}}),
    ("too many authentication failures", "çok fazla kimlik doğrulama hatası",
     {"openssh": {"E4": 2, "E5": 2, "E7": 1, "E15": 1, "E16": 1, "E17": 1, "E18": 1}}),
    ("connection reset by peer", "bağlantı karşı taraftan kesildi", {"openssh": {"E11": 2}, "linux": {"E116": 2}}),
    ("kerberos authentication failure", "kerberos kimlik doğrulama başarısız", {"linux": {"E61": 2, "E13": 1, "E14": 1}}),
    ("anonymous ftp login", "anonim ftp girişi", {"linux": {"E9": 2}}),
    ("service startup succeeded", "servis başarıyla başlatıldı",
     {"linux": {**dict.fromkeys(("E38", "E49", "E58", "E65", "E85", "E92", "E93", "E94", "E106"), 2), "E105": 1},
      "windows": {"E48": 2}}),
    ("failed to upload reports", "rapor yükleme başarısız",
     {"windows": {"E38": 2, "E39": 2, "E43": 2, "E41": 1, "E42": 1}}),
    ("invalid package", "geçersiz paket hatası", {"windows": {"E21": 2, "E18": 1, "E20": 1, "E50": 1}}),
    ("backup failed", "yedek oluşturulamadı", {"windows": {"E19": 2}}),
    ("processor information", "işlemci bilgisi",
     {"linux": {"E33": 2, "E40": 2, "E32": 1, "E34": 1, "E35": 1, "E52": 1, "E56": 1, "E57": 1}}),
    ("available memory", "kullanılabilir bellek", {"linux": {"E70": 2, "E2": 2, "E3": 2, "E108": 1}}),
    ("selinux security module", "selinux güvenlik modülü",
     {"linux": {"E97": 2, "E98": 2, "E99": 2, "E100": 2, "E96": 1, "E107": 1, "E26": 1, "E46": 1}}),
    ("reboot required", "yeniden başlatma gerekiyor", {"windows": {"E25": 2, "E30": 2, "E31": 2}}),
    ("windows update session", "windows güncelleme oturumu", {"windows": {"E36": 2}}),
    ("usb driver registered", "usb sürücüsü", {"linux": {"E110": 2, "E111": 2}}),
    ("device removed", "aygıt kaldırıldı", {"linux": {"E89": 2, "E36": 1}}),
)

Ranker = Callable[[str], list[int]]


def load(source: str) -> list[tuple[str, str]]:
    with (DATA / f"{source}.csv").open(encoding="utf-8", newline="") as handle:
        return [(row["event"], row["message"]) for row in csv.DictReader(handle)]


def collection() -> tuple[list[str], list[tuple[str, str]]]:
    """Every distinct message once, with the statement it came from. The server also indexes a repeated message once."""
    texts: list[str] = []
    labels: list[tuple[str, str]] = []
    for source in SOURCES:
        for message, event in dict.fromkeys((message, event) for event, message in load(source)):
            texts.append(message)
            labels.append((source, event))
    return texts, labels


# Measures ----------------------------------------------------------------------


def average_precision(ranking: list[int], relevant: set[int]) -> float:
    found, total = 0, 0.0
    for rank, document in enumerate(ranking, 1):
        if document in relevant:
            found += 1
            total += found / rank
    return total / len(relevant)


def ndcg(ranking: list[int], grades: dict[int, int], depth: int = 10) -> float:
    def gain(values: list[int]) -> float:
        return sum((2 ** grade - 1) / math.log2(rank + 1) for rank, grade in enumerate(values, 1))

    return gain([grades.get(document, 0) for document in ranking[:depth]]) / gain(sorted(grades.values(), reverse=True)[:depth])


def randomization_test(left: list[float], right: list[float], rounds: int = 20_000, seed: int = 7) -> float:
    """Two sided p value of the mean difference when the systems are exchanged at random within each query."""
    rng = random.Random(seed)
    differences = [a - b for a, b in zip(left, right, strict=True)]
    observed = abs(sum(differences))
    extreme = sum(abs(sum(d if rng.random() < 0.5 else -d for d in differences)) >= observed - 1e-12 for _ in range(rounds))
    return (extreme + 1) / (rounds + 1)


# Experiment 1: search ----------------------------------------------------------


def rankers(texts: list[str]) -> dict[str, Ranker]:
    lowered = [text.lower() for text in texts]
    newest_first = range(len(texts) - 1, -1, -1)
    size = len(texts)

    def phrase(query: str) -> list[int]:
        return [i for i in newest_first if query.lower() in lowered[i]]

    def all_words(query: str) -> list[int]:
        parts = query.lower().split()
        return [i for i in newest_first if all(part in lowered[i] for part in parts)]

    stemmed = textsearch.TextIndex(texts)
    original = textsearch.stem
    textsearch.analyze.cache_clear()
    textsearch.stem = lambda word: word  # type: ignore[assignment]
    plain = textsearch.TextIndex(texts)
    textsearch.stem = original
    textsearch.analyze.cache_clear()

    def unstemmed(query: str) -> list[int]:
        textsearch.stem = lambda word: word  # type: ignore[assignment]
        try:
            return [hit.document for hit in plain.search(query, size, synonyms=False)]
        finally:
            textsearch.stem = original

    return {
        "substring": phrase,
        "all_words": all_words,
        "tfidf": lambda query: [hit.document for hit in stemmed.similar(query, size)],
        "bm25_plain": unstemmed,
        "bm25_stem": lambda query: [hit.document for hit in stemmed.search(query, size, synonyms=False)],
        "bm25_full": lambda query: [hit.document for hit in stemmed.search(query, size)],
    }


def run_search(texts: list[str], labels: list[tuple[str, str]]) -> dict:
    queries = []
    for english, turkish, relevant in NEEDS:
        grades = {i: relevant[source][event] for i, (source, event) in enumerate(labels) if event in relevant.get(source, {})}
        queries += [("en", english, grades), ("tr", turkish, grades)]

    methods: dict[str, dict] = {}
    precision: dict[str, list[float]] = {}
    for name, rank in rankers(texts).items():
        rows = []
        for language, query, grades in queries:
            ranking = rank(query)
            rows.append({
                "language": language, "query": query, "relevant": len(grades),
                "ap": average_precision(ranking, set(grades)), "ndcg10": ndcg(ranking, grades),
                "p10": sum(document in grades for document in ranking[:10]) / 10, "found": bool(set(ranking) & set(grades)),
            })
        precision[name] = [row["ap"] for row in rows]
        methods[name] = {
            scope: {
                "map": round(statistics.fmean(row["ap"] for row in chosen), 3),
                "ndcg10": round(statistics.fmean(row["ndcg10"] for row in chosen), 3),
                "p10": round(statistics.fmean(row["p10"] for row in chosen), 3),
                "answered": sum(row["found"] for row in chosen),
            }
            for scope in ("all", "en", "tr")
            for chosen in [[row for row in rows if scope in ("all", row["language"])]]
        }
        if name == "bm25_full":
            details = [{**row, "ap": round(row["ap"], 3), "ndcg10": round(row["ndcg10"], 3)} for row in rows]
    return {
        "documents": len(texts), "queries": len(queries), "methods": methods, "per_query": details,
        "p_values": {name: round(randomization_test(precision["bm25_full"], values), 5)
                     for name, values in precision.items() if name != "bm25_full"},
    }


def run_parameters(texts: list[str], labels: list[tuple[str, str]]) -> list[dict]:
    """The sensitivity of MAP to the two constants of BM25. The server uses the usual values, not the best row."""
    index = textsearch.TextIndex(texts)
    rows = []
    for k1 in (0.6, 1.2, 2.0):
        for b in (0.0, 0.4, 0.75, 1.0):
            values = []
            for english, turkish, relevant in NEEDS:
                wanted = {i for i, (source, event) in enumerate(labels) if event in relevant.get(source, {})}
                values += [average_precision([hit.document for hit in index.search(query, len(texts), k1=k1, b=b)], wanted)
                           for query in (english, turkish)]
            rows.append({"k1": k1, "b": b, "map": round(statistics.fmean(values), 3)})
    return rows


# Experiment 2: similar records --------------------------------------------------


def run_similar(texts: list[str], labels: list[tuple[str, str]], depth: int = 10) -> dict:
    index = textsearch.TextIndex(texts)
    sizes = Counter(labels)
    shares, first, chance = [], [], []
    for i, text in enumerate(texts):
        others = sizes[labels[i]] - 1
        if not others:
            continue
        hits = index.similar(text, depth, exclude=(i,))
        wanted = min(depth, others)
        shares.append(sum(labels[hit.document] == labels[i] for hit in hits[:wanted]) / wanted)
        first.append(bool(hits) and labels[hits[0].document] == labels[i])
        chance.append(others / (len(texts) - 1))
    return {"queries": len(shares), "precision": round(statistics.fmean(shares), 3),
            "first_correct": round(statistics.fmean(first), 3), "chance": round(statistics.fmean(chance), 3)}


# Experiment 3: patterns ---------------------------------------------------------


def grouping_scores(events: list[str], groups: list[list[int]]) -> dict[str, float]:
    """Grouping accuracy counts a message only when its group is exactly right; pairwise F1 forgives a stray member."""
    truth: dict[str, set[int]] = defaultdict(set)
    for i, event in enumerate(events):
        truth[event].add(i)
    exact = {frozenset(members) for members in truth.values()}
    accuracy = sum(len(members) for members in groups if frozenset(members) in exact) / len(events)

    def pairs(count: int) -> int:
        return count * (count - 1) // 2

    both = sum(pairs(n) for members in groups for n in Counter(events[i] for i in members).values())
    found, real = sum(pairs(len(members)) for members in groups), sum(pairs(len(members)) for members in truth.values())
    return {"grouping_accuracy": round(accuracy, 3), "pairwise_f1": round(2 * both / (found + real), 3)}


def run_patterns() -> dict:
    result: dict[str, dict] = {}
    for source in SOURCES:
        rows = load(source)
        events, messages = [event for event, _ in rows], [message for _, message in rows]
        exact: dict[str, list[int]] = defaultdict(list)
        for i, message in enumerate(messages):
            exact[message].append(i)
        started = time.perf_counter()
        patterns = logpatterns.group(messages)
        seconds = time.perf_counter() - started
        result[source] = {
            "statements": len(set(events)), "patterns": len(patterns), "messages_per_second": round(len(messages) / seconds, -3),
            **grouping_scores(events, [pattern.members for pattern in patterns]),
            "identical_text": grouping_scores(events, list(exact.values())),
            "by_threshold": {str(threshold): grouping_scores(events, [p.members for p in logpatterns.group(messages, threshold)])
                             for threshold in THRESHOLDS},
        }
    return result


def run_speed(texts: list[str], size: int = 20_000, seed: int = 11) -> dict:
    """The cost at the largest collection the server indexes, made from the real messages with changed numbers."""
    rng = random.Random(seed)
    many = [f"{rng.choice(texts)} {rng.randrange(10**6)}" for _ in range(size)]
    textsearch.analyze.cache_clear()
    started = time.perf_counter()
    index = textsearch.TextIndex(many)
    build = time.perf_counter() - started
    times = []
    for english, turkish, _ in NEEDS:
        for query in (english, turkish):
            started = time.perf_counter()
            index.search(query)
            times.append((time.perf_counter() - started) * 1000)
    return {"documents": size, "build_seconds": round(build, 2), "query_ms_median": round(statistics.median(times), 1),
            "query_ms_max": round(max(times), 1)}


# Output ------------------------------------------------------------------------

METHOD_NAMES = {
    "substring": "Alt dize (önceki arama)", "all_words": "Tüm sözcükler", "tfidf": "TF-IDF, kosinüs",
    "bm25_plain": "BM25", "bm25_stem": "BM25 + kök", "bm25_full": "BM25 + kök + eş anlam",
}


def main() -> None:
    parser = argparse.ArgumentParser(description="Metin araması ve kalıp çıkarma deneyleri.")
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument("--output", type=Path, default=RESULTS_FILE)
    args = parser.parse_args()

    texts, labels = collection()
    results = {
        "search": run_search(texts, labels), "parameters": run_parameters(texts, labels),
        "similar": run_similar(texts, labels), "patterns": run_patterns(), "speed": run_speed(texts),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not args.no_figures:
        import plots

        plots.retrieval_figures(results, METHOD_NAMES, logpatterns.SIMILARITY)

    search = results["search"]
    print(f"\nArama: {search['documents']} farklı kayıt, {search['queries']} sorgu")
    print(f"  {'Yöntem':<26}{'MAP':>7}{'nDCG@10':>9}{'P@10':>7}{'MAP en':>8}{'MAP tr':>8}{'p':>9}")
    for name, title in METHOD_NAMES.items():
        row = search["methods"][name]
        print(f"  {title:<26}{row['all']['map']:>7.3f}{row['all']['ndcg10']:>9.3f}{row['all']['p10']:>7.3f}"
              f"{row['en']['map']:>8.3f}{row['tr']['map']:>8.3f}{search['p_values'].get(name, ''):>9}")
    similar = results["similar"]
    print(f"\nBenzer kayıt: {similar['queries']} kayıt, ilk 10'da aynı deyim {similar['precision']:.3f}, rastgele {similar['chance']:.3f}")
    print("\nKalıp çıkarma")
    for source, row in results["patterns"].items():
        print(f"  {source:<9} {row['statements']:>3} deyim, {row['patterns']:>3} kalıp, gruplama doğruluğu {row['grouping_accuracy']:.3f},"
              f" ikili F1 {row['pairwise_f1']:.3f} (aynı metin: {row['identical_text']['pairwise_f1']:.3f})")
    print(f"\nSüre: {results['speed']}\nSonuçlar: {args.output}")


if __name__ == "__main__":
    main()
