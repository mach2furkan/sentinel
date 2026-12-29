"""Ranked search, similar records and message patterns: the pure functions first, then the API over a real database."""

import math
from datetime import datetime, timedelta, timezone

import pytest

from app import logpatterns, textsearch
from app.textsearch import TextIndex, analyze, fold, stem


def test_folding_treats_turkish_and_plain_spelling_alike():
    assert fold("BAŞARISIZ İşlem") == fold("basarisiz ISLEM") == "basarisiz islem"
    assert analyze("Oturumların") == analyze("oturum")
    assert stem("10.0.0.5") == "10.0.0.5"


def test_technical_words_are_kept_whole_and_in_parts():
    terms = analyze("sshd.service WindowsUpdateAgent 10.0.0.5 ve")
    assert {"sshd.service", "sshd", "10.0.0.5", "agent"} <= set(terms)
    assert "ve" not in terms and "10" not in terms


def test_bm25_equals_the_formula():
    index = TextIndex(["disk disk dolu", "disk hazir", "fan durdu calisiyor simdi"])
    hit = next(hit for hit in index.search("disk", synonyms=False) if hit.document == 0)
    idf = math.log(1 + (3 - 2 + 0.5) / (2 + 0.5))
    assert hit.score == pytest.approx(idf * 2 * 2.2 / (2 + 1.2 * (0.25 + 0.75 * 3 / 3)))
    assert [h.document for h in index.search("disk", synonyms=False)] == [0, 1]


def test_a_rare_word_weighs_more_and_a_synonym_less_than_the_word():
    index = TextIndex(["alpha beta", "alpha gamma", "alpha delta"])
    assert index.search("alpha gamma")[0].document == 1
    index = TextIndex(["password changed", "parola degisti"])
    found = index.search("parola")
    assert [hit.document for hit in found] == [1, 0]
    assert found[1].score == pytest.approx(textsearch.SYNONYM_WEIGHT * index.idf(stem("password")) * 2.2 / 2.2)
    assert len(index.search("parola", synonyms=False)) == 1


def test_cosine_is_one_for_the_same_text_and_bounded():
    texts = ["Failed password for root", "Failed password for admin", "disk hazir"]
    index = TextIndex(texts)
    hits = index.similar(texts[0])
    assert hits[0].document == 0 and hits[0].score == pytest.approx(1)
    assert 0 < hits[1].score < 1 and len(hits) == 2
    assert index.similar(texts[0], exclude=[0])[0].document == 1
    assert TextIndex([]).search("root") == [] and TextIndex([]).similar("root") == []


def test_patterns_mask_variables_and_keep_different_statements_apart():
    found = logpatterns.group([
        "Failed password for root from 10.0.0.1 port 22 ssh2", "Failed password for ali from 10.0.0.2 port 4100 ssh2",
        "Connection closed by 10.0.0.1", "",
    ])
    assert [pattern.members for pattern in found] == [[0, 1], [2], [3]]
    assert found[0].text == "Failed password for <*> from <*> port <*> <*>"
    assert logpatterns.surprise(1, 8) == 3


# API -------------------------------------------------------------------------


def log(message: str, severity: str = "low", hours_ago: float = 0, **details) -> dict:
    stamp = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()
    return {"category": "log", "severity": severity, "message": message, "ts": stamp, "details": details}


def test_search_ranks_across_languages_and_explains(client, viewer, agent):
    agent.ingest(events=[
        log("Başarısız oturum açma denemesi: ayse (10.9.8.7)", kind="auth_failure", user="ayse", address="10.9.8.7"),
        log("Başarısız oturum açma denemesi: ayse (10.9.8.7)", kind="auth_failure", user="ayse", address="10.9.8.7", hours_ago=1),
        log("kernel: disk write error on sda", severity="medium"),
        log("nginx: configuration reloaded"),
    ])

    def search(q: str, **params) -> dict:
        response = client.get("/api/events/search", params={"q": q, "host_id": agent.host_id, **params}, headers=viewer)
        assert response.status_code == 200, response.text
        return response.json()

    result = search("failed login")
    assert result["items"][0]["message"].startswith("Başarısız oturum açma")
    assert result["items"][0]["count"] == 2 and result["items"][0]["matched"]
    assert search("disk hatası")["items"][0]["message"].startswith("kernel: disk")
    assert search("10.9.8.7")["items"][0]["details"]["address"] == "10.9.8.7"
    assert search("disk", severity="low")["items"] == []
    assert search("ve ile")["items"] == []
    agent.ingest(events=[log("disk replaced")])
    assert len(search("disk")["items"]) == 2, "a new record is found at once"
    assert client.get("/api/events/search", params={"q": ""}, headers=viewer).status_code == 422


def test_similar_records_leave_out_the_record_itself(client, viewer, agent):
    agent.ingest(events=[log(f"zebra motoru durdu: birim {name} bakimda") for name in ("alfa", "beta", "gama")])
    first = client.get("/api/events/search", params={"q": "zebra alfa", "host_id": agent.host_id}, headers=viewer).json()["items"][0]
    result = client.get(f"/api/events/{first['id']}/similar", headers=viewer).json()
    assert result["identical"] == 1
    assert {item["message"].split()[4] for item in result["items"][:2]} == {"beta", "gama"}
    assert all(item["id"] != first["id"] and 0.1 <= item["score"] <= 1 for item in result["items"])
    assert client.get("/api/events/999999999/similar", headers=viewer).status_code == 404


def test_patterns_put_the_rare_and_severe_first(client, viewer, agent):
    agent.ingest(events=[
        *(log(f"Failed password for user{i} from 10.0.0.{i} port {i}", hours_ago=30) for i in range(1, 6)),
        log("Audit log was cleared by operator", severity="high"), log("fan speed normal again", severity="info"),
    ])
    params = {"host_id": agent.host_id, "category": "log"}
    common = client.get("/api/events/patterns", params=params, headers=viewer).json()
    assert common["patterns"] == 3 and common["items"][0]["count"] == 5 and not common["items"][0]["new"]
    rare = client.get("/api/events/patterns", params={**params, "rare": True}, headers=viewer).json()["items"]
    assert rare[0]["example"] == "Audit log was cleared by operator" and rare[0]["new"]
    assert rare[0]["surprise"] == round(math.log2(7), 1)
