import { useQuery } from "@tanstack/react-query";
import { formatRelative } from "../lib/format";
import { getHostAccounts } from "../lib/respondApi";
import { Card, Empty, ErrorNotice, Loading } from "./ui";

/** The local accounts of the computer and which of them are administrators. */
export function HostAccounts({ hostId }: { hostId: string }) {
  const query = useQuery({
    queryKey: ["host", hostId, "accounts"],
    queryFn: () => getHostAccounts(hostId),
    refetchInterval: 60_000,
  });
  const accounts = query.data?.accounts;
  return (
    <Card
      title="Yerel Hesaplar"
      note={accounts ? `${accounts.length} hesap, ${accounts.filter((a) => a.admin).length} yönetici · ${formatRelative(query.data?.ts)}` : undefined}
      flush
    >
      <ErrorNotice error={query.error} />
      {query.isLoading ? (
        <Loading />
      ) : !accounts ? (
        !query.error && <Empty title="Hesap bilgisi yok">Ajan yerel hesapları bildirmedi; ajan sürümü eski olabilir.</Empty>
      ) : accounts.length === 0 ? (
        <Empty title="Yerel hesap bulunmuyor" />
      ) : (
        <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
          <table className="table">
            <thead>
              <tr>
                <th>Hesap</th>
                <th>Kimlik</th>
                <th>Yönetici</th>
                <th>Durum</th>
              </tr>
            </thead>
            <tbody>
              {accounts.map((account) => (
                <tr key={account.name}>
                  <td className="cell-title">{account.name}</td>
                  <td className="mono">{account.uid || "-"}</td>
                  <td>
                    {account.admin ? (
                      <span className="badge">
                        <span className="dot medium" />
                        Yönetici
                      </span>
                    ) : (
                      "Hayır"
                    )}
                  </td>
                  <td>{account.disabled === null ? "Bilinmiyor" : account.disabled ? "Devre dışı" : "Etkin"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
