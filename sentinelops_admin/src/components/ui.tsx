"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useRouter } from "next/navigation";
import { api, getRole, getToken, Role } from "@/lib/api";

// Colours are CSS variables (see app/globals.css) so the dark/light theme switch reaches inline styles too.
export const colors = {
  bg: "var(--bg-soft)", panel: "var(--panel)", border: "var(--border)", text: "var(--text)", muted: "var(--muted)",
  accent: "var(--accent)", ok: "var(--ok)", warn: "var(--warn)", bad: "var(--bad)", orange: "var(--orange)",
};

// Inputs are styled globally; this stays so existing `{ ...fieldStyle, width: 140 }` overrides keep working.
export const fieldStyle: React.CSSProperties = {};

export function Card({ title, children, right, step }: {
  title?: string; children: React.ReactNode; right?: React.ReactNode; step?: number;
}) {
  return (
    <section className="card">
      {(title || right) && (
        <div className="card-head">
          <h2 className="card-title">
            {step !== undefined && <span className="step">{step}</span>}
            {title}
          </h2>
          {right}
        </div>
      )}
      {children}
    </section>
  );
}

export function Btn({ children, onClick, kind = "primary", disabled, type = "button", small }: {
  children: React.ReactNode; onClick?: () => void; kind?: "primary" | "ghost" | "danger";
  disabled?: boolean; type?: "button" | "submit"; small?: boolean;
}) {
  return (
    <button type={type} onClick={onClick} disabled={disabled} className={`btn ${kind}${small ? " small" : ""}`}>
      {children}
    </button>
  );
}

/**
 * A small dropdown button that groups several related actions under one label (e.g. "Access control")
 * instead of a long flat row of buttons. Closes on an outside click or after an item is picked.
 */
export function Menu({ label, children }: { label: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; right: number } | null>(null);
  const btnWrap = useRef<HTMLDivElement>(null);
  const dropdown = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    function onClick(e: MouseEvent) {
      const target = e.target as Node;
      if (btnWrap.current?.contains(target)) return;
      if (dropdown.current?.contains(target)) return;
      setOpen(false);
    }
    function onScrollOrResize() { setOpen(false); }
    document.addEventListener("mousedown", onClick);
    window.addEventListener("scroll", onScrollOrResize, true);
    window.addEventListener("resize", onScrollOrResize);
    return () => {
      document.removeEventListener("mousedown", onClick);
      window.removeEventListener("scroll", onScrollOrResize, true);
      window.removeEventListener("resize", onScrollOrResize);
    };
  }, [open]);

  function toggle() {
    if (!open && btnWrap.current) {
      const r = btnWrap.current.getBoundingClientRect();
      setPos({ top: r.bottom + 4, right: window.innerWidth - r.right });
    }
    setOpen((o) => !o);
  }

  return (
    <div ref={btnWrap} style={{ position: "relative", display: "inline-block" }}>
      <Btn small kind="ghost" onClick={toggle}>{label} ▾</Btn>
      {open && pos && createPortal(
        <div
          ref={dropdown}
          onClick={() => setOpen(false)}
          style={{
            position: "fixed", top: pos.top, right: pos.right, marginTop: 0, zIndex: 1000, minWidth: 210,
            background: colors.panel, border: `1px solid ${colors.border}`, borderRadius: 8,
            boxShadow: "0 6px 18px rgba(0,0,0,.18)", padding: 6, display: "flex", flexDirection: "column", gap: 2,
            textAlign: "left",
          }}
        >
          {children}
        </div>,
        document.body
      )}
    </div>
  );
}

/** One row inside a {@link Menu}. */
export function MenuItem({ onClick, children }: { onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="menu-item"
      style={{
        display: "block", width: "100%", textAlign: "left", padding: "7px 10px", border: "none",
        background: "transparent", cursor: "pointer", borderRadius: 6, fontSize: 13, color: colors.text,
      }}
    >
      {children}
    </button>
  );
}

/**
 * A floating popup (backdrop + centered card), portaled to document.body so it is never clipped by a
 * scrollable ancestor (same reason {@link Menu} uses a portal). Clicking the backdrop or pressing Escape
 * closes it; clicking inside the card does not.
 */
export function Modal({ title, onClose, children, width = 560, closeOnBackdropClick = true }: {
  title?: string; onClose: () => void; children: React.ReactNode; width?: number; closeOnBackdropClick?: boolean;
}) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) { if (e.key === "Escape") onClose(); }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  return createPortal(
    <div
      onClick={closeOnBackdropClick ? onClose : undefined}
      style={{
        position: "fixed", inset: 0, zIndex: 2000, background: "rgba(0,0,0,.45)",
        display: "flex", alignItems: "flex-start", justifyContent: "center", overflowY: "auto", padding: "40px 16px",
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%", maxWidth: width, background: colors.panel, border: `1px solid ${colors.border}`,
          borderRadius: 12, boxShadow: "0 12px 32px rgba(0,0,0,.28)", padding: 18,
        }}
      >
        {title && (
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
            <h3 style={{ margin: 0, fontSize: 15 }}>{title}</h3>
            <Btn small kind="ghost" onClick={onClose}>Close</Btn>
          </div>
        )}
        {children}
      </div>
    </div>,
    document.body
  );
}

/** A labelled input. `error` shows "<name> is required"-style text right under the field. */
export function Field({ label, children, error, required, hint }: {
  label: string; children: React.ReactNode; error?: string | null; required?: boolean; hint?: string;
}) {
  return (
    <label className={`field${error ? " has-error" : ""}`}>
      <span className="label-text">{label}{required && <span className="req" aria-hidden="true">*</span>}</span>
      {children}
      {hint && !error && <span className="hint">{hint}</span>}
      {error && <div className="field-error" role="alert">{error}</div>}
    </label>
  );
}

export function Grid({ children, min = 220 }: { children: React.ReactNode; min?: number }) {
  return <div style={{ display: "grid", gridTemplateColumns: `repeat(auto-fit, minmax(${min}px, 1fr))`, gap: 14 }}>{children}</div>;
}

const badgeColor: Record<string, string> = {
  VERIFIED: colors.ok, SIGNED: colors.ok, LAB: colors.accent, COMPLETED: colors.ok, PASSED: colors.ok,
  UNVERIFIED: colors.muted, DRAFT: colors.muted, EXPIRED: colors.warn, PENDING: colors.warn,
  CRITICAL: colors.bad, HIGH: colors.orange, MEDIUM: colors.warn, LOW: colors.accent, INFORMATIONAL: colors.muted,
  OPEN: colors.warn, IN_PROGRESS: colors.accent, FIXED: colors.accent, RETEST_PASS: colors.ok, RETEST_FAIL: colors.bad,
  CLOSED: colors.ok, FALSE_POSITIVE: colors.muted, QUEUED: colors.muted, RUNNING: colors.accent, STOPPED: colors.muted,
  PENDING_APPROVAL: colors.warn, REJECTED: colors.bad, REVOKED: colors.bad, FAILED: colors.bad,
  AWAITING_AUTHORIZATION: colors.warn,
};
export function Badge({ text }: { text: string }) {
  const c = badgeColor[text] || colors.muted;
  return (
    <span className="badge" style={{ color: c, borderColor: `color-mix(in srgb, ${c} 55%, transparent)`, background: `color-mix(in srgb, ${c} 13%, transparent)` }}>
      {text.replace(/_/g, " ")}
    </span>
  );
}

/** Inline message for ONE section of a page. Render it right under the button that caused it. */
export function Msg({ err, ok }: { err?: string | null; ok?: string | null }) {
  if (!err && !ok) return null;
  return <div className={`msg ${err ? "err" : "ok"}`} role={err ? "alert" : "status"}>{err || ok}</div>;
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}

/**
 * "Watch it live" slideshow for a browser-recon crawl or a guided-flow run: polls that run's single
 * latest preview JPEG about once a second while `active` (status QUEUED/RUNNING) is true, and renders it.
 * Not a video stream - each poll is a fresh, independent frame (see api.ts's reconLiveFrame /
 * businessFlowLiveFrame, and the recon-runner module's LiveScreenshot that produces them). Shows nothing
 * - never a broken-image icon - until the first frame lands (the first second or two of a run has none
 * yet), and stops polling as soon as `active` goes false.
 */
export function LiveFrame({ kind, id, active }: { kind: "recon" | "flow"; id: string | null; active: boolean }) {
  const [src, setSrc] = useState<string | null>(null);

  useEffect(() => {
    if (!active || !id) { setSrc(null); return; }
    let current: string | null = null;
    let cancelled = false;
    const tick = () => {
      const frame = kind === "recon" ? api.reconLiveFrame(id) : api.businessFlowLiveFrame(id);
      frame.then((url) => {
        if (cancelled) { if (url) URL.revokeObjectURL(url); return; }
        if (url) {
          const prev = current;
          current = url;
          setSrc(url);
          if (prev) URL.revokeObjectURL(prev);
        }
      });
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
      if (current) URL.revokeObjectURL(current);
    };
  }, [active, id, kind]);

  if (!active || !src) return null;
  return (
    <img
      src={src}
      alt="Live browser preview"
      onError={() => setSrc(null)}
      style={{ maxWidth: "100%", marginTop: 8, display: "block", border: `1px solid ${colors.border}`, borderRadius: 6 }}
    />
  );
}

export function fmt(d?: string | null) {
  return d ? new Date(d).toLocaleString() : "-";
}

// ---------------------------------------------------------------------------------------------
// Form validation. Every rule names its field, so the message is "<Field name> is required".
// ---------------------------------------------------------------------------------------------
export type Rule = { label: string; value: unknown; email?: boolean; min?: number; required?: boolean };

export function useValidation() {
  const [errors, setErrors] = useState<Record<string, string>>({});

  /** Returns true when every rule passes; otherwise stores a message per failing field. */
  const check = useCallback((rules: Record<string, Rule>) => {
    const next: Record<string, string> = {};
    for (const [key, r] of Object.entries(rules)) {
      const v = r.value;
      const empty = Array.isArray(v) ? v.length === 0 : typeof v === "string" ? v.trim() === "" : v === null || v === undefined;
      if (empty) {
        if (r.required !== false) next[key] = `${r.label} is required`;
        continue;
      }
      if (typeof v === "string") {
        if (r.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.trim())) next[key] = `${r.label} must be a valid email address`;
        else if (r.min && v.length < r.min) next[key] = `${r.label} must be at least ${r.min} characters`;
      }
    }
    setErrors(next);
    return Object.keys(next).length === 0;
  }, []);

  const clear = useCallback((key: string) => {
    setErrors((p) => { if (!p[key]) return p; const { [key]: _drop, ...rest } = p; return rest; });
  }, []);
  const reset = useCallback(() => setErrors({}), []);
  return { errors, check, clear, reset };
}

/** Redirects to /login when there is no session. Returns the current role once known. */
export function useSession(allowed?: Role[]): { ready: boolean; role: Role | null } {
  const router = useRouter();
  const [state, setState] = useState<{ ready: boolean; role: Role | null }>({ ready: false, role: null });
  useEffect(() => {
    if (!getToken()) { router.replace("/login"); return; }
    setState({ ready: true, role: getRole() });
  }, [router]);
  if (state.ready && allowed && state.role && !allowed.includes(state.role)) {
    return { ready: false, role: state.role };
  }
  return state;
}

export const isStaff = (r: Role | null) => r === "ADMIN" || r === "MANAGER" || r === "TESTER";
export const canDecide = (r: Role | null) => r === "ADMIN" || r === "MANAGER";
