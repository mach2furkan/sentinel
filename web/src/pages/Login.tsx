import { Activity, FileSearch, Network, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Logo } from "../components/Layout";
import { ErrorNotice } from "../components/ui";
import { useAuth } from "../lib/auth";

export function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [asked, setAsked] = useState(false);
  const [code, setCode] = useState("");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (await login(username, password, asked ? code : undefined)) setAsked(true);
    } catch (reason) {
      setError(reason);
      setCode("");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <aside className="login-aside">
        <div className="brand" style={{ padding: 0, border: 0 }}>
          <Logo size={30} />
          <span className="brand-name">SENTINEL</span>
        </div>
        <div>
          <h1>Merkezi sistem izleme, siber güvenlik ve anomali tespiti</h1>
          <p>
            Kurumunuzdaki bilgisayarların performans ve güvenlik durumunu tek bir yönetim panelinden gerçek zamanlı
            olarak takip edin.
          </p>
          <ul className="login-points">
            <li>
              <Activity size={18} /> İşlemci, bellek, disk ve ağ kullanımının anlık izlenmesi
            </li>
            <li>
              <ShieldCheck size={18} /> Güvenlik duvarı, antivirüs ve güncelleme denetimi
            </li>
            <li>
              <Network size={18} /> Şüpheli süreç ve ağ bağlantılarının tespiti
            </li>
            <li>
              <FileSearch size={18} /> SHA-256 ile dosya bütünlüğü ve merkezi olay kaydı
            </li>
          </ul>
        </div>
        <div style={{ fontSize: 12.5, color: "#7f8da3" }}>Yetkisiz erişim girişimleri kayıt altına alınır.</div>
      </aside>

      <main className="login-panel">
        <form className="login-form" onSubmit={submit}>
          <div>
            <h2>{asked ? "Doğrulama Kodu" : "Oturum Aç"}</h2>
            <p className="muted" style={{ marginTop: 4 }}>
              {asked
                ? "Doğrulama uygulamasındaki 6 haneli kodu veya bir kurtarma kodunu girin."
                : "Devam etmek için kurumsal hesabınızla giriş yapın."}
            </p>
          </div>
          <ErrorNotice error={error} />
          {asked ? (
            <label className="field">
              <span className="field-label">Kod</span>
              <input
                className="input mono"
                value={code}
                onChange={(event) => setCode(event.target.value)}
                autoComplete="one-time-code"
                maxLength={32}
                autoFocus
                required
              />
            </label>
          ) : (
            <>
          <label className="field">
            <span className="field-label">Kullanıcı adı</span>
            <input
              className="input"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
              autoFocus
              required
            />
          </label>
          <label className="field">
            <span className="field-label">Parola</span>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
              required
            />
          </label>
            </>
          )}
          <button className="btn primary" type="submit" disabled={busy}>
            {busy ? "Doğrulanıyor..." : "Giriş Yap"}
          </button>
          {asked && (
            <button
              className="btn"
              type="button"
              onClick={() => {
                setAsked(false);
                setCode("");
                setError(null);
              }}
            >
              Başka hesapla giriş yap
            </button>
          )}
        </form>
      </main>
    </div>
  );
}
