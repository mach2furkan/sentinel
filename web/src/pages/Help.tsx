import { useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, PageHeader } from "../components/ui";
import { SHORTCUTS } from "../lib/governance";
import { searchTopics, type Topic } from "../lib/team";
import { GLOSSARY, HOW_TO, SCORES } from "./helpContent";
import "./Workbench.css";

function Topics({ title, topics }: { title: string; topics: Topic[] }) {
  if (topics.length === 0) return null;
  return (
    <Card title={title}>
      <dl className="tm-topics">
        {topics.map((topic) => (
          <div key={topic.title}>
            <dt>{topic.title}</dt>
            <dd>
              {topic.text} {topic.to && <Link to={topic.to}>{topic.link}</Link>}
            </dd>
          </div>
        ))}
      </dl>
    </Card>
  );
}

export function HelpPage() {
  const [text, setText] = useState("");
  const found = [HOW_TO, SCORES, GLOSSARY].map((topics) => searchTopics(topics, text));
  return (
    <>
      <PageHeader title="Yardım" subtitle="Sık yapılan işler, puanların anlamı ve terimler" />
      <div className="stack">
        <input className="input" type="search" aria-label="Yardımda ara" placeholder="Ara: bakım, risk puanı, çalındı…" value={text} onChange={(event) => setText(event.target.value)} />
        <Topics title="Nasıl yapılır?" topics={found[0]} />
        <Topics title="Puanlar ne anlama gelir?" topics={found[1]} />
        <Topics title="Terimler" topics={found[2]} />
        {found.every((topics) => topics.length === 0) && <Empty title="Aramanıza uyan konu yok" />}
        {!text && (
          <Card title="Klavye kısayolları" note="Önce G, ardından harfe basın. Ctrl+K hızlı aramayı, ? bu listeyi açar.">
            <div className="wb-chips">
              {SHORTCUTS.map((item) => (
                <Link key={item.key} className="badge" to={item.to}>
                  <kbd>G {item.key.toUpperCase()}</kbd> {item.title}
                </Link>
              ))}
            </div>
          </Card>
        )}
      </div>
    </>
  );
}
