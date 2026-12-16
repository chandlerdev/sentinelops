"use client";

import { useEffect, useState } from "react";
import { api, setSession } from "@/lib/api";
import { useRouter } from "next/navigation";
import { Btn, Field, Msg, colors, useValidation } from "@/components/ui";

export default function Login() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const v = useValidation();

  useEffect(() => {
    try {
      if (sessionStorage.getItem("sentinelops_expired")) {
        sessionStorage.removeItem("sentinelops_expired");
        setErr("Your session expired. Please sign in again.");
      }
    } catch { /* ignore */ }
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    if (!v.check({
      email: { label: "Email", value: email, email: true },
      password: { label: "Password", value: password },
    })) return;
    setBusy(true);
    try {
      const res = await api.login(email.trim(), password);
      setSession(res.token, res.role);
      router.push("/");
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <div className="auth-logo">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 3l8 3v6c0 4.5-3.2 8.2-8 9-4.8-.8-8-4.5-8-9V6l8-3z" /><path d="M9 12l2 2 4-4" />
          </svg>
        </div>
        <h1>Sign in to SentinelOps</h1>
        <p className="page-sub" style={{ fontSize: 13 }}>Authorized security assessments. Nothing is scanned without verification and a signed authorization.</p>
        <form onSubmit={submit} noValidate style={{ display: "grid", gap: 16, marginTop: 18 }}>
          <Field label="Email" required error={v.errors.email}>
            <input type="email" autoComplete="username" value={email} placeholder="you@company.com"
                   onChange={(e) => { setEmail(e.target.value); v.clear("email"); }} />
          </Field>
          <Field label="Password" required error={v.errors.password}>
            <div style={{ position: "relative" }}>
              <input type={showPassword ? "text" : "password"} autoComplete="current-password" value={password}
                     style={{ width: "100%", paddingRight: 36 }}
                     onChange={(e) => { setPassword(e.target.value); v.clear("password"); }} />
              <button type="button" onClick={() => setShowPassword((s) => !s)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      aria-pressed={showPassword}
                      style={{
                        position: "absolute", right: 8, top: "50%", transform: "translateY(-50%)",
                        background: "none", border: "none", padding: 4, cursor: "pointer",
                        display: "flex", color: colors.muted,
                      }}>
                {showPassword ? (
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M3 3l18 18" />
                    <path d="M10.58 10.58a2 2 0 1 0 2.83 2.83" />
                    <path d="M9.88 5.09A10.94 10.94 0 0 1 12 5c6 0 10 7 10 7a17.5 17.5 0 0 1-3.17 4.2M6.6 6.6C3.9 8.3 2 12 2 12s4 7 10 7a10.6 10.6 0 0 0 4.1-.83" />
                  </svg>
                ) : (
                  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z" />
                    <circle cx="12" cy="12" r="3" />
                  </svg>
                )}
              </button>
            </div>
          </Field>
          <Btn type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</Btn>
          <Msg err={err} />
        </form>
      </div>
    </div>
  );
}
