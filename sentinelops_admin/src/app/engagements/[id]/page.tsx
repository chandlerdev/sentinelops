"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { SeverityBars, Stat } from "@/components/charts";
import {
  Badge, Btn, canDecide, Card, colors, Empty, Field, fmt, Grid, isStaff, LiveFrame, Menu, MenuItem, Modal, Msg,
  useSession, useValidation,
} from "@/components/ui";

const METHODS = ["WEB", "API", "NETWORK", "TLS"];
// Only WEB/API scans branch on ACTIVE vs PASSIVE; TLS (testssl) and NETWORK (nmap) ignore mode entirely.
const MODE_MATTERS = (category: string) => category === "WEB" || category === "API";
const toIso = (local: string) => (local ? new Date(local).toISOString() : "");

// Where a message is shown. Each section of the page has its own, right under the button that caused it.
type Section = "register" | "panel" | "auth" | "authForm" | "scan" | "runs" | "schedList" | "sched" | "report" | "findings" | "manualFinding";
type Note = { err?: string | null; ok?: string | null };

// Values for our own practice target (OWASP Juice Shop in Docker, see lab/docker-compose.yml).
const JUICE_SHOP = { value: "172.28.0.10", baseUrl: "http://172.28.0.10:3000", label: "OWASP Juice Shop (lab)", lab: true, sharedHostException: false };

export default function EngagementDetail({ params }: { params: { id: string } }) {
  const id = params.id;
  const { ready, role } = useSession();
  const [engagement, setEngagement] = useState<any>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [stepTab, setStepTab] = useState(1);
  const [targets, setTargets] = useState<any[]>([]);
  const [auths, setAuths] = useState<any[]>([]);
  const [findings, setFindings] = useState<any[]>([]);
  const [fFilter, setFFilter] = useState<{ severity?: string; status?: string; tool?: string }>({});
  const blankManualFinding = { targetId: "", title: "", severity: "MEDIUM", location: "", description: "", remediation: "" };
  const [manualFindingForm, setManualFindingForm] = useState(blankManualFinding);
  const [manualFindingOpen, setManualFindingOpen] = useState(false);
  const vMf = useValidation();
  const [dash, setDash] = useState<any>(null);
  const [scheds, setScheds] = useState<any[]>([]);
  const [sForm, setSForm] = useState({ targetId: "", category: "WEB", mode: "PASSIVE", intervalDays: 7 });
  const [fDetail, setFDetail] = useState<any>(null);
  const [note, setNote] = useState("");
  const [runs, setRuns] = useState<any[]>([]);
  const [notes, setNotes] = useState<Partial<Record<Section, Note>>>({});
  const n = (s: Section): Note => notes[s] || {};

  // target registration
  const [tForm, setTForm] = useState({ value: "", baseUrl: "", label: "", lab: false, sharedHostException: false });
  const vT = useValidation();
  // per-target panel
  const [panel, setPanel] = useState<{ targetId: string; kind: "gate" | "creds" | "identities" | "idor" | "idenum" | "privesc" | "registration" | "authbypass" | "errdisclosure" | "upload" | "business" | "webattack" | "otp" | "deps" | "runall" | "recon" | "inventory" | "flow" } | null>(null);
  const [gate, setGate] = useState({ category: "WEB", mode: "PASSIVE" });
  const [gateResult, setGateResult] = useState<any>(null);
  // authorization form
  const blank = {
    title: "", approverName: "", approverContact: "", emergencyContact: "", evidenceRef: "",
    windowStart: "", windowEnd: "", allowActive: false, allowAuthenticated: false, excluded: "", methods: ["WEB"] as string[], targetIds: [] as string[],
  };
  const [aForm, setAForm] = useState(blank);
  const vA = useValidation();
  // scan
  const [scan, setScan] = useState({ targetId: "", category: "WEB", mode: "PASSIVE" });
  const vS = useValidation();
  const vSch = useValidation();

  function load() {
    api.engagement(id).then(setEngagement).catch((e) => setLoadErr(e.message));
    api.targets(id).then(setTargets).catch(() => {});
    api.authorizations(id).then(setAuths).catch(() => {});
    api.findings(id, fFilter).then(setFindings).catch(() => {});
    api.engagementDashboard(id).then(setDash).catch(() => {});
    api.schedules(id).then(setScheds).catch(() => {});
    api.scans(id).then(setRuns).catch(() => {});
  }
  useEffect(() => { if (ready) load(); }, [ready, id, fFilter]);
  // While a scan is queued or running, refresh every few seconds.
  const busy = runs.some((r) => r.status === "QUEUED" || r.status === "RUNNING");
  useEffect(() => {
    if (!ready || !busy) return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [ready, busy, id]);

  /** Permanently deletes every finding for THIS engagement only - other engagements are never touched. */
  async function clearFindings() {
    if (!window.confirm("Permanently delete ALL findings for this engagement? This cannot be undone.")) return;
    await run("findings", () => api.clearFindings(id), "All findings for this engagement were deleted.");
  }
  /** Permanently deletes every scan run for THIS engagement only - refuses while any scan is queued/running. */
  async function clearScans() {
    if (!window.confirm("Permanently delete ALL scan history for this engagement? This cannot be undone.")) return;
    await run("runs", () => api.clearScans(id), "All scan history for this engagement was deleted.");
  }

  /** Runs an action and shows its result in `section` only (every other message is cleared). */
  async function run(section: Section, fn: () => Promise<any>, success?: string) {
    setNotes({});
    try {
      const r = await fn();
      if (success) setNotes({ [section]: { ok: success } });
      load();
      return r;
    } catch (e: any) {
      setNotes({ [section]: { err: e.message } });
      return null;
    }
  }
  const say = (section: Section, m: Note) => setNotes({ [section]: m });

  const targetName = (tid: string) => targets.find((t) => t.id === tid)?.value || tid;
  const canWork = isStaff(role);

  async function register(e: React.FormEvent) {
    e.preventDefault();
    setNotes({});
    if (!vT.check({ value: { label: "Target", value: tForm.value } })) return;
    const r = await run("register", () => api.registerTarget(id, tForm), "Target registered. It is NOT yet authorized.");
    if (r) setTForm({ value: "", baseUrl: "", label: "", lab: false, sharedHostException: false });
  }

  async function doGate(t: any) {
    const r = await run("panel", () => api.gateCheck(id, t.id, gate.category, gate.mode));
    if (r) setGateResult(r);
  }

  // ---- DNS hygiene (Phase 5: NET-09; see PENTEST_COVERAGE_PLAN.md) ----
  const [dnsResult, setDnsResult] = useState<any>(null);
  const [dnsBusy, setDnsBusy] = useState(false);
  async function runDns(t: any) {
    setDnsBusy(true);
    try {
      const r = await api.runDnsHygiene(id, t.id);
      setDnsResult(r);
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setDnsResult({ error: e.message });
    } finally {
      setDnsBusy(false);
    }
  }

  // ---- credentials / OpenAPI ----
  const [cred, setCred] = useState<any>(null);
  const [credForm, setCredForm] = useState({ name: "Authorization", value: "" });
  const vC = useValidation();
  const [openApiUrl, setOpenApiUrl] = useState("");
  async function openCreds(t: any) {
    setPanel({ targetId: t.id, kind: "creds" });
    setCred(null); setOpenApiUrl(t.openApiUrl || ""); setCredForm({ name: "Authorization", value: "" }); vC.reset();
    try { setCred(await api.credential(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function saveCred(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vC.check({
      name: { label: "Header name", value: credForm.name },
      value: { label: "Header value", value: credForm.value },
    })) return;
    const r = await run("panel", () => api.setCredential(id, t.id, credForm.name, credForm.value), "Credential saved (encrypted). The value cannot be shown again.");
    setCredForm({ ...credForm, value: "" });
    if (r) setCred(await api.credential(id, t.id));
  }
  async function removeCred(t: any) {
    await run("panel", () => api.deleteCredential(id, t.id), "Credential removed.");
    setCred(await api.credential(id, t.id));
  }
  async function saveOpenApi(e: React.FormEvent, t: any) {
    e.preventDefault();
    await run("panel", () => api.setOpenApi(id, t.id, openApiUrl), openApiUrl ? "API definition saved." : "API definition cleared.");
  }

  // ---- test identities (Phase 0 of the logic-testing engine; see PENTEST_COVERAGE_PLAN.md) ----
  const [identities, setIdentities] = useState<any[]>([]);
  const blankIdentity = {
    label: "", loginUrl: "", usernameField: "email", passwordField: "password",
    username: "", password: "", tokenPath: "token", sessionType: "HEADER_BEARER",
    probeUrl: "", logoutUrl: "", logoutMethod: "POST",
    otpVerifyUrl: "", otpField: "otp", otpChallengeField: "", otpChallengeRequestField: "",
  };
  const [idForm, setIdForm] = useState(blankIdentity);
  const vI = useValidation();
  const [loginResult, setLoginResult] = useState<Record<string, any>>({});
  async function openIdentities(t: any) {
    setPanel({ targetId: t.id, kind: "identities" });
    setIdForm({ ...blankIdentity, loginUrl: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/login" : `https://${t.value}/login` });
    setLoginResult({});
    try { setIdentities(await api.testIdentities(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addIdentity(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vI.check({
      label: { label: "Label", value: idForm.label },
      loginUrl: { label: "Login URL", value: idForm.loginUrl },
      username: { label: "Username", value: idForm.username },
      password: { label: "Password", value: idForm.password },
    })) return;
    const r = await run("panel", () => api.createTestIdentity(id, t.id, idForm), "Test identity saved. The password cannot be shown again.");
    if (r) {
      setIdForm({ ...blankIdentity, loginUrl: idForm.loginUrl });
      setIdentities(await api.testIdentities(id, t.id));
      if (runAllPendingAfterIdentity && r.id) {
        // Came here because a zero-credential crack failed on "Run everything" - jump back and re-run it
        // now that a sample test identity exists, instead of making the tester click twice.
        setRunAllPendingAfterIdentity(false);
        setRunAllIdentityId(r.id);
        setPanel({ targetId: t.id, kind: "runall" });
        runAll(t);
      }
    }
  }
  async function removeIdentity(t: any, identityId: string) {
    await run("panel", () => api.deleteTestIdentity(id, t.id, identityId), "Test identity removed.");
    setIdentities(await api.testIdentities(id, t.id));
  }
  const [renameLabel, setRenameLabel] = useState<Record<string, string>>({});
  async function renameIdentity(t: any, identityId: string) {
    const label = (renameLabel[identityId] || "").trim();
    if (!label) return;
    const r = await run("panel", () => api.renameTestIdentity(id, t.id, identityId, label), "Renamed.");
    if (r) { setRenameLabel({ ...renameLabel, [identityId]: "" }); setIdentities(await api.testIdentities(id, t.id)); }
  }
  const [editTokenPath, setEditTokenPath] = useState<Record<string, string>>({});
  async function saveTokenPath(t: any, idt: any) {
    const tokenPath = (editTokenPath[idt.id] ?? "").trim();
    if (!tokenPath) return;
    const r = await run("panel", () => api.updateTestIdentity(id, t.id, idt.id, {
      loginUrl: idt.loginUrl, usernameField: idt.usernameField, passwordField: idt.passwordField,
      username: idt.username, password: "", tokenPath, sessionType: idt.sessionType,
      probeUrl: idt.probeUrl, logoutUrl: idt.logoutUrl, logoutMethod: idt.logoutMethod,
      otpVerifyUrl: idt.otpVerifyUrl, otpField: idt.otpField,
      otpChallengeField: idt.otpChallengeField, otpChallengeRequestField: idt.otpChallengeRequestField,
    }), "Token path updated.");
    if (r) { setEditTokenPath({ ...editTokenPath, [idt.id]: "" }); setIdentities(await api.testIdentities(id, t.id)); }
  }

  // ---- edit-identity popup: every field in one place, instead of the rename/token-path mini-edits above ----
  const [editingIdentity, setEditingIdentity] = useState<any | null>(null);
  const [editForm, setEditForm] = useState<any>(blankIdentity);
  const vE = useValidation();
  function openEditIdentity(idt: any) {
    setNotes({});
    vE.clear("label"); vE.clear("loginUrl"); vE.clear("username");
    setEditForm({
      label: idt.label, loginUrl: idt.loginUrl, usernameField: idt.usernameField || "email",
      passwordField: idt.passwordField || "password", username: idt.username, password: "",
      tokenPath: idt.tokenPath || "token", sessionType: idt.sessionType || "HEADER_BEARER",
      probeUrl: idt.probeUrl || "", logoutUrl: idt.logoutUrl || "", logoutMethod: idt.logoutMethod || "POST",
      otpVerifyUrl: idt.otpVerifyUrl || "", otpField: idt.otpField || "otp",
      otpChallengeField: idt.otpChallengeField || "", otpChallengeRequestField: idt.otpChallengeRequestField || "",
    });
    setEditingIdentity(idt);
  }
  async function saveIdentityEdit(t: any) {
    if (!vE.check({
      label: { label: "Label", value: editForm.label },
      loginUrl: { label: "Login URL", value: editForm.loginUrl },
      username: { label: "Username", value: editForm.username },
    })) return;
    if (editForm.label.trim() !== editingIdentity.label) {
      const renamed = await run("panel", () => api.renameTestIdentity(id, t.id, editingIdentity.id, editForm.label.trim()), undefined);
      if (!renamed) return;
    }
    const r = await run("panel", () => api.updateTestIdentity(id, t.id, editingIdentity.id, {
      loginUrl: editForm.loginUrl, usernameField: editForm.usernameField, passwordField: editForm.passwordField,
      username: editForm.username, password: editForm.password, tokenPath: editForm.tokenPath,
      sessionType: editForm.sessionType, probeUrl: editForm.probeUrl, logoutUrl: editForm.logoutUrl,
      logoutMethod: editForm.logoutMethod, otpVerifyUrl: editForm.otpVerifyUrl, otpField: editForm.otpField,
      otpChallengeField: editForm.otpChallengeField, otpChallengeRequestField: editForm.otpChallengeRequestField,
    }), "Identity updated.");
    if (r) { setEditingIdentity(null); setIdentities(await api.testIdentities(id, t.id)); }
  }
  async function tryLogin(t: any, identityId: string) {
    setNotes({});
    try {
      const r = await api.testIdentityLogin(id, t.id, identityId);
      setLoginResult({ ...loginResult, [identityId]: r });
      if (r.otpRequired) setOtpPrompt({ identityId, otp: "", err: null });
    } catch (e: any) {
      setLoginResult({ ...loginResult, [identityId]: { error: e.message } });
    }
  }
  // Password accepted, but this identity's login needs an OTP code next - the real, dynamic code comes
  // from a human reading it off their own email/SMS/authenticator app, right then; it's never guessed or
  // stored server-side.
  const [otpPrompt, setOtpPrompt] = useState<{ identityId: string; otp: string; err: string | null } | null>(null);
  async function submitOtp(t: any) {
    if (!otpPrompt || !otpPrompt.otp.trim()) return;
    try {
      const r = await api.testIdentityLoginOtp(id, t.id, otpPrompt.identityId, otpPrompt.otp.trim());
      setLoginResult({ ...loginResult, [otpPrompt.identityId]: r });
      if (!r.otpRequired) setOtpPrompt(null);
      else setOtpPrompt({ ...otpPrompt, err: r.detail || "OTP was not accepted." });
    } catch (e: any) {
      setOtpPrompt({ ...otpPrompt, err: e.message });
    }
  }
  const [defaultCredsResult, setDefaultCredsResult] = useState<Record<string, any>>({});
  const [defaultCredsBusy, setDefaultCredsBusy] = useState<string | null>(null);
  async function runDefaultCreds(t: any, identityId: string) {
    setNotes({});
    setDefaultCredsBusy(identityId);
    try {
      const r = await api.runDefaultCredsCheck(id, t.id, identityId);
      setDefaultCredsResult({ ...defaultCredsResult, [identityId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setDefaultCredsResult({ ...defaultCredsResult, [identityId]: { error: e.message } });
    } finally {
      setDefaultCredsBusy(null);
    }
  }
  const [authCheckResult, setAuthCheckResult] = useState<Record<string, any>>({});
  const [authChecksBusy, setAuthChecksBusy] = useState<string | null>(null);
  async function runAuthChecks(t: any, identityId: string) {
    setNotes({});
    setAuthChecksBusy(identityId);
    try {
      const r = await api.runAuthChecks(id, t.id, identityId);
      setAuthCheckResult({ ...authCheckResult, [identityId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setAuthCheckResult({ ...authCheckResult, [identityId]: { error: e.message } });
    } finally {
      setAuthChecksBusy(null);
    }
  }

  // ---- IDOR probes (Phase 2 of the logic-testing engine; see PENTEST_COVERAGE_PLAN.md) ----
  const [idorProbesList, setIdorProbesList] = useState<any[]>([]);
  const blankIdor = { label: "", urlTemplate: "", method: "GET", bodyTemplate: "", identityAId: "", resourceIdA: "", identityBId: "", resourceIdB: "" };
  const [idorForm, setIdorForm] = useState(blankIdor);
  const vIdor = useValidation();
  const [idorResult, setIdorResult] = useState<Record<string, any>>({});
  const [idorBusy, setIdorBusy] = useState<string | null>(null);
  async function openIdor(t: any) {
    setPanel({ targetId: t.id, kind: "idor" });
    setIdorForm({ ...blankIdor, urlTemplate: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/api/resource/{id}" : `https://${t.value}/api/resource/{id}` });
    setIdorResult({});
    try {
      const [probesList, idsList] = await Promise.all([api.idorProbes(id, t.id), api.testIdentities(id, t.id)]);
      setIdorProbesList(probesList);
      setIdentities(idsList); // the identity dropdowns below need the same list the "Test identities" panel uses
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addIdor(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vIdor.check({
      label: { label: "Label", value: idorForm.label },
      urlTemplate: { label: "URL template", value: idorForm.urlTemplate },
      identityAId: { label: "Identity A", value: idorForm.identityAId },
      resourceIdA: { label: "A's own resource id", value: idorForm.resourceIdA },
      identityBId: { label: "Identity B", value: idorForm.identityBId },
      resourceIdB: { label: "B's own resource id", value: idorForm.resourceIdB },
    })) return;
    const r = await run("panel", () => api.createIdorProbe(id, t.id, idorForm), "IDOR probe saved.");
    if (r) { setIdorForm({ ...blankIdor, urlTemplate: idorForm.urlTemplate }); setIdorProbesList(await api.idorProbes(id, t.id)); }
  }
  async function removeIdor(t: any, probeId: string) {
    await run("panel", () => api.deleteIdorProbe(id, t.id, probeId), "IDOR probe removed.");
    setIdorProbesList(await api.idorProbes(id, t.id));
  }
  async function runIdor(t: any, probeId: string) {
    setNotes({});
    setIdorBusy(probeId);
    try {
      const r = await api.runIdorProbe(id, t.id, probeId);
      setIdorResult({ ...idorResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setIdorResult({ ...idorResult, [probeId]: { error: e.message } });
    } finally {
      setIdorBusy(null);
    }
  }

  // ---- Id enumeration probes (ACC-07): ONE identity, own id read out of its login response ----
  const [idEnumProbesList, setIdEnumProbesList] = useState<any[]>([]);
  const blankIdEnum = { label: "", urlTemplate: "", identityId: "", idPath: "", idRange: 2 };
  const [idEnumForm, setIdEnumForm] = useState(blankIdEnum);
  const vIdEnum = useValidation();
  const [idEnumResult, setIdEnumResult] = useState<Record<string, any>>({});
  const [idEnumBusy, setIdEnumBusy] = useState<string | null>(null);
  async function openIdEnum(t: any) {
    setPanel({ targetId: t.id, kind: "idenum" });
    setIdEnumForm({ ...blankIdEnum, urlTemplate: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/api/resource/{id}" : `https://${t.value}/api/resource/{id}` });
    setIdEnumResult({});
    try {
      const [probesList, idsList] = await Promise.all([api.idEnumProbes(id, t.id), api.testIdentities(id, t.id)]);
      setIdEnumProbesList(probesList);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addIdEnum(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vIdEnum.check({
      label: { label: "Label", value: idEnumForm.label },
      urlTemplate: { label: "URL template", value: idEnumForm.urlTemplate },
      identityId: { label: "Identity", value: idEnumForm.identityId },
      idPath: { label: "Id path", value: idEnumForm.idPath },
    })) return;
    const r = await run("panel", () => api.createIdEnumProbe(id, t.id, { ...idEnumForm, idRange: Number(idEnumForm.idRange) }), "Id enumeration probe saved.");
    if (r) { setIdEnumForm({ ...blankIdEnum, urlTemplate: idEnumForm.urlTemplate }); setIdEnumProbesList(await api.idEnumProbes(id, t.id)); }
  }
  async function removeIdEnum(t: any, probeId: string) {
    await run("panel", () => api.deleteIdEnumProbe(id, t.id, probeId), "Id enumeration probe removed.");
    setIdEnumProbesList(await api.idEnumProbes(id, t.id));
  }
  async function runIdEnum(t: any, probeId: string) {
    setNotes({});
    setIdEnumBusy(probeId);
    try {
      const r = await api.runIdEnumProbe(id, t.id, probeId);
      setIdEnumResult({ ...idEnumResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setIdEnumResult({ ...idEnumResult, [probeId]: { error: e.message } });
    } finally {
      setIdEnumBusy(null);
    }
  }

  // ---- Vertical privilege escalation / HTTP method tampering (ACC-02, ACC-08) ----
  const [privEscProbesList, setPrivEscProbesList] = useState<any[]>([]);
  const blankPrivEsc = { label: "", identityId: "", method: "GET", url: "", bodyTemplate: "" };
  const [privEscForm, setPrivEscForm] = useState(blankPrivEsc);
  const vPrivEsc = useValidation();
  const [privEscResult, setPrivEscResult] = useState<Record<string, any>>({});
  const [privEscBusy, setPrivEscBusy] = useState<string | null>(null);
  async function openPrivEsc(t: any) {
    setPanel({ targetId: t.id, kind: "privesc" });
    setPrivEscForm({ ...blankPrivEsc, url: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/admin" : `https://${t.value}/admin` });
    setPrivEscResult({});
    try {
      const [probesList, idsList] = await Promise.all([api.privEscProbes(id, t.id), api.testIdentities(id, t.id)]);
      setPrivEscProbesList(probesList);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addPrivEsc(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vPrivEsc.check({
      label: { label: "Label", value: privEscForm.label },
      identityId: { label: "Identity", value: privEscForm.identityId },
      method: { label: "Method", value: privEscForm.method },
      url: { label: "URL", value: privEscForm.url },
    })) return;
    const r = await run("panel", () => api.createPrivEscProbe(id, t.id, privEscForm), "Privilege escalation probe saved.");
    if (r) { setPrivEscForm({ ...blankPrivEsc, url: privEscForm.url }); setPrivEscProbesList(await api.privEscProbes(id, t.id)); }
  }
  async function removePrivEsc(t: any, probeId: string) {
    await run("panel", () => api.deletePrivEscProbe(id, t.id, probeId), "Privilege escalation probe removed.");
    setPrivEscProbesList(await api.privEscProbes(id, t.id));
  }
  async function runPrivEsc(t: any, probeId: string) {
    setNotes({});
    setPrivEscBusy(probeId);
    try {
      const r = await api.runPrivEscProbe(id, t.id, probeId);
      setPrivEscResult({ ...privEscResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setPrivEscResult({ ...privEscResult, [probeId]: { error: e.message } });
    } finally {
      setPrivEscBusy(null);
    }
  }

  // ---- Registration/account abuse (Category B: REG-01 duplicate email, REG-02 response leak, REG-03 mass assignment) ----
  const [registrationProbesList, setRegistrationProbesList] = useState<any[]>([]);
  const blankRegistration = { label: "", registerUrl: "", method: "POST", bodyTemplate: '{"email":"{{email}}","password":"Probe-1234!"}' };
  const [registrationForm, setRegistrationForm] = useState(blankRegistration);
  const vRegistration = useValidation();
  const [registrationResult, setRegistrationResult] = useState<Record<string, any>>({});
  const [registrationBusy, setRegistrationBusy] = useState<string | null>(null);
  async function openRegistration(t: any) {
    setPanel({ targetId: t.id, kind: "registration" });
    setRegistrationForm({ ...blankRegistration, registerUrl: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/api/register" : `https://${t.value}/api/register` });
    setRegistrationResult({});
    try { setRegistrationProbesList(await api.registrationProbes(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addRegistration(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vRegistration.check({
      label: { label: "Label", value: registrationForm.label },
      registerUrl: { label: "Registration URL", value: registrationForm.registerUrl },
      bodyTemplate: { label: "Body template", value: registrationForm.bodyTemplate },
    })) return;
    const r = await run("panel", () => api.createRegistrationProbe(id, t.id, registrationForm), "Registration probe saved.");
    if (r) { setRegistrationForm({ ...blankRegistration, registerUrl: registrationForm.registerUrl }); setRegistrationProbesList(await api.registrationProbes(id, t.id)); }
  }
  async function removeRegistration(t: any, probeId: string) {
    await run("panel", () => api.deleteRegistrationProbe(id, t.id, probeId), "Registration probe removed.");
    setRegistrationProbesList(await api.registrationProbes(id, t.id));
  }
  async function runRegistration(t: any, probeId: string) {
    setNotes({});
    setRegistrationBusy(probeId);
    try {
      const r = await api.runRegistrationProbe(id, t.id, probeId);
      setRegistrationResult({ ...registrationResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setRegistrationResult({ ...registrationResult, [probeId]: { error: e.message } });
    } finally {
      setRegistrationBusy(null);
    }
  }

  // ---- No-session forced-browsing admin access check (ACC-09) ----
  const [authBypassProbesList, setAuthBypassProbesList] = useState<any[]>([]);
  const blankAuthBypass = { label: "", method: "GET", url: "", bodyTemplate: "" };
  const [authBypassForm, setAuthBypassForm] = useState(blankAuthBypass);
  const vAuthBypass = useValidation();
  const [authBypassResult, setAuthBypassResult] = useState<Record<string, any>>({});
  const [authBypassBusy, setAuthBypassBusy] = useState<string | null>(null);
  async function openAuthBypass(t: any) {
    setPanel({ targetId: t.id, kind: "authbypass" });
    setAuthBypassForm({ ...blankAuthBypass, url: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/admin" : `https://${t.value}/admin` });
    setAuthBypassResult({});
    try { setAuthBypassProbesList(await api.authBypassProbes(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addAuthBypass(e: React.FormEvent, t: any) {
    e.preventDefault();
    if (!vAuthBypass.check({
      label: { label: "Label", value: authBypassForm.label },
      url: { label: "URL", value: authBypassForm.url },
    })) return;
    const r = await run("panel", () => api.createAuthBypassProbe(id, t.id, authBypassForm), "Auth bypass probe saved.");
    if (r) { setAuthBypassForm({ ...blankAuthBypass, url: authBypassForm.url }); setAuthBypassProbesList(await api.authBypassProbes(id, t.id)); }
  }
  async function removeAuthBypass(t: any, probeId: string) {
    await run("panel", () => api.deleteAuthBypassProbe(id, t.id, probeId), "Auth bypass probe removed.");
    setAuthBypassProbesList(await api.authBypassProbes(id, t.id));
  }
  async function runAuthBypass(t: any, probeId: string) {
    setNotes({});
    setAuthBypassBusy(probeId);
    try {
      const r = await api.runAuthBypassProbe(id, t.id, probeId);
      setAuthBypassResult({ ...authBypassResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setAuthBypassResult({ ...authBypassResult, [probeId]: { error: e.message } });
    } finally {
      setAuthBypassBusy(null);
    }
  }

  // ---- Verbose error/stack-trace disclosure + parameter-count auth-bypass pattern (ERR-01, ERR-02) ----
  const [errorDisclosureProbesList, setErrorDisclosureProbesList] = useState<any[]>([]);
  const blankErrorDisclosure = { label: "", method: "GET", url: "" };
  const [errorDisclosureForm, setErrorDisclosureForm] = useState(blankErrorDisclosure);
  const vErrorDisclosure = useValidation();
  const [errorDisclosureResult, setErrorDisclosureResult] = useState<Record<string, any>>({});
  const [errorDisclosureBusy, setErrorDisclosureBusy] = useState<string | null>(null);
  async function openErrorDisclosure(t: any) {
    setPanel({ targetId: t.id, kind: "errdisclosure" });
    setErrorDisclosureForm({ ...blankErrorDisclosure, url: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/auth/check" : `https://${t.value}/auth/check` });
    setErrorDisclosureResult({});
    try { setErrorDisclosureProbesList(await api.errorDisclosureProbes(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addErrorDisclosure(e: React.FormEvent, t: any) {
    e.preventDefault();
    if (!vErrorDisclosure.check({
      label: { label: "Label", value: errorDisclosureForm.label },
      url: { label: "URL", value: errorDisclosureForm.url },
    })) return;
    const r = await run("panel", () => api.createErrorDisclosureProbe(id, t.id, errorDisclosureForm), "Error disclosure probe saved.");
    if (r) { setErrorDisclosureForm({ ...blankErrorDisclosure, url: errorDisclosureForm.url }); setErrorDisclosureProbesList(await api.errorDisclosureProbes(id, t.id)); }
  }
  async function removeErrorDisclosure(t: any, probeId: string) {
    await run("panel", () => api.deleteErrorDisclosureProbe(id, t.id, probeId), "Error disclosure probe removed.");
    setErrorDisclosureProbesList(await api.errorDisclosureProbes(id, t.id));
  }
  async function runErrorDisclosure(t: any, probeId: string) {
    setNotes({});
    setErrorDisclosureBusy(probeId);
    try {
      const r = await api.runErrorDisclosureProbe(id, t.id, probeId);
      setErrorDisclosureResult({ ...errorDisclosureResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setErrorDisclosureResult({ ...errorDisclosureResult, [probeId]: { error: e.message } });
    } finally {
      setErrorDisclosureBusy(null);
    }
  }

  // ---- "Run everything": chains WEB/API/TLS (or NETWORK) scans + login/auth/default-creds for one target ----
  const [runAllIdentityId, setRunAllIdentityId] = useState("");
  const [runAllResult, setRunAllResult] = useState<any>(null);
  const [runAllBusy, setRunAllBusy] = useState(false);
  // Set when the tester is sent to the "Test identities" panel because a zero-credential crack failed, so
  // that adding an identity there jumps straight back to "Run everything" and re-runs it automatically.
  const [runAllPendingAfterIdentity, setRunAllPendingAfterIdentity] = useState(false);
  async function openRunAll(t: any) {
    setPanel({ targetId: t.id, kind: "runall" });
    setRunAllResult(null);
    setRunAllIdentityId("");
    try { setIdentities(await api.testIdentities(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function runAll(t: any) {
    setNotes({});
    setRunAllBusy(true);
    setRunAllResult(null);
    try {
      const r = await api.runAll(id, t.id, runAllIdentityId || undefined);
      setRunAllResult(r);
      if (r && r.autoCreatedIdentityId) {
        // The backend cracked a login with no prior credentials and auto-created a test identity from it -
        // reflect that identity here so a re-run reuses it instead of cracking again.
        setRunAllIdentityId(r.autoCreatedIdentityId);
        try { setIdentities(await api.testIdentities(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
      }
      load(); // scans were queued and/or checks may have added confirmed findings
    } catch (e: any) {
      setRunAllResult({ error: e.message });
    } finally {
      setRunAllBusy(false);
    }
  }

  // ---- Browser-based reconnaissance / API discovery engine (Playwright). Read-only, no attack payload. ----
  const [reconCrawls, setReconCrawls] = useState<any[]>([]);
  const [reconSelected, setReconSelected] = useState<any>(null);
  const [reconPages, setReconPages] = useState<any[]>([]);
  const [reconEndpoints, setReconEndpoints] = useState<any[]>([]);
  const [reconIdentityId, setReconIdentityId] = useState("");
  const [reconBusy, setReconBusy] = useState(false);

  // Task 6: API Inventory - target-wide, deduplicated view of recon-discovered endpoints.
  const [inventory, setInventory] = useState<any[]>([]);
  const [inventoryFilters, setInventoryFilters] = useState({ method: "", auth: "", resourceBased: "", stateChanging: "" });
  const [suggestForm, setSuggestForm] = useState<Record<string, { identityBId: string; resourceIdB: string }>>({});
  async function openRecon(t: any) {
    setPanel({ targetId: t.id, kind: "recon" });
    setReconSelected(null);
    setReconPages([]);
    setReconEndpoints([]);
    setReconIdentityId("");
    try {
      const [crawlsList, idsList] = await Promise.all([api.listReconCrawls(id, t.id), api.testIdentities(id, t.id)]);
      setReconCrawls(crawlsList);
      setIdentities(idsList);
      if (crawlsList.length > 0) await viewReconCrawl(crawlsList[0]); // most recent crawl, so reopening the panel doesn't need another "View" click
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function startReconCrawl(t: any) {
    setNotes({});
    setReconBusy(true);
    try {
      await api.startRecon(id, t.id, reconIdentityId || null);
      setReconCrawls(await api.listReconCrawls(id, t.id));
    } catch (e: any) {
      say("panel", { err: e.message });
    } finally {
      setReconBusy(false);
    }
  }
  async function viewReconCrawl(crawl: any) {
    setReconSelected(crawl);
    try {
      const [p, e] = await Promise.all([api.getReconPages(crawl.id), api.getReconEndpoints(crawl.id)]);
      setReconPages(p);
      setReconEndpoints(e);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function refreshRecon(t: any) {
    const list = await api.listReconCrawls(id, t.id);
    setReconCrawls(list);
    if (reconSelected) {
      const fresh = list.find((c: any) => c.id === reconSelected.id);
      if (fresh) { setReconSelected(fresh); viewReconCrawl(fresh); }
    }
  }
  // While any recon crawl is queued or running, auto-refresh status every ~2s (so the "watch it live"
  // frame below knows when to stop polling too), same pattern the flow-runs list uses.
  const reconBusyPoll = panel?.kind === "recon" && reconCrawls.some((c) => c.status === "QUEUED" || c.status === "RUNNING");
  useEffect(() => {
    if (!reconBusyPoll) return;
    const t = setInterval(() => {
      const target = targets.find((x: any) => x.id === panel?.targetId);
      if (target) refreshRecon(target);
    }, 2000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reconBusyPoll, panel?.targetId]);
  // Clears crawl results only (recon_crawl cascades to its pages/endpoints in the DB); Test Identities,
  // IDOR probes and Findings are separate rows and are never touched, so the same identity can re-crawl clean.
  async function deleteReconCrawl(t: any, crawl: any) {
    if (!confirm("Delete this crawl and its discovered pages/endpoints? Test identities and any IDOR/business probes are kept.")) return;
    try {
      await api.deleteReconCrawl(id, t.id, crawl.id);
      const list = await api.listReconCrawls(id, t.id);
      setReconCrawls(list);
      if (reconSelected?.id === crawl.id) {
        setReconSelected(null);
        setReconPages([]);
        setReconEndpoints([]);
        if (list.length > 0) await viewReconCrawl(list[0]);
      }
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  // Section 7 of the recon spec: make a discovered endpoint directly usable by the EXISTING IDOR / business-
  // logic probes, instead of building a second testing engine - reuse, never duplicate.
  function guessIdUrlTemplate(url: string): string {
    try {
      const u = new URL(url);
      const parts = u.pathname.split("/");
      for (let i = parts.length - 1; i >= 0; i--) {
        if (/^\d+$/.test(parts[i])) { parts[i] = "{id}"; u.pathname = parts.join("/"); return u.toString(); }
      }
    } catch { /* not a parseable absolute URL; fall through */ }
    return url;
  }
  function scrollToPanel() {
    document.getElementById("active-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  async function useEndpointInIdor(t: any, e: any) {
    setNotes({});
    await openIdor(t);
    setIdorForm((f: any) => ({ ...f, urlTemplate: guessIdUrlTemplate(e.url), method: e.method }));
    scrollToPanel();
  }
  async function useEndpointInBusiness(t: any, e: any) {
    setNotes({});
    await openBusiness(t);
    setBusinessForm((f: any) => ({ ...f, requestUrl: e.url }));
    scrollToPanel();
  }
  async function openInventory(t: any) {
    setPanel({ targetId: t.id, kind: "inventory" });
    setInventoryFilters({ method: "", auth: "", resourceBased: "", stateChanging: "" });
    try {
      const [inv, idsList] = await Promise.all([api.discoveredEndpoints(id, t.id), api.testIdentities(id, t.id)]);
      setInventory(inv);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  function filteredInventory() {
    return inventory.filter((e) =>
      (!inventoryFilters.method || e.method === inventoryFilters.method) &&
      (!inventoryFilters.auth || (inventoryFilters.auth === "yes" ? e.authIndicator : !e.authIndicator)) &&
      (!inventoryFilters.resourceBased || (inventoryFilters.resourceBased === "yes" ? e.resourceBased : !e.resourceBased)) &&
      (!inventoryFilters.stateChanging || (inventoryFilters.stateChanging === "yes" ? e.stateChanging : !e.stateChanging)));
  }
  async function suggestIdor(t: any, e: any) {
    const form = suggestForm[e.id] || { identityBId: "", resourceIdB: "" };
    const r = await run("panel", () => api.suggestIdorProbe(id, t.id, e.id, form), "IDOR probe created from this endpoint.");
    if (r) setInventory(await api.discoveredEndpoints(id, t.id));
  }
  function downloadReconExport() {
    if (!reconSelected) return;
    api.exportRecon(reconSelected.id).then((data) => {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = `recon-${reconSelected.id}.json`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    }).catch((e: any) => say("panel", { err: e.message }));
  }

  // ---- Guided Business Flow: tester-authored checkout recipe replayed by a Playwright runner, so the
  // manual "log in, click through checkout, note the order id, repeat for a second account, cross-check
  // IDOR" workflow is automated instead of clicked through by hand every time. ----
  const [flowRecipes, setFlowRecipes] = useState<any[]>([]);
  const blankFlowStep = { action: "click", selector: "", value: "", pattern: "" };
  const blankFlowRecipe = { label: "", orderIdPath: "id" };
  const [flowRecipeForm, setFlowRecipeForm] = useState(blankFlowRecipe);
  const [flowStepsForm, setFlowStepsForm] = useState<any[]>([{ ...blankFlowStep }]);
  const [flowEditingId, setFlowEditingId] = useState<string | null>(null);
  const vFlow = useValidation();
  const [flowSelectedRecipe, setFlowSelectedRecipe] = useState<any>(null);
  const [flowRuns, setFlowRuns] = useState<any[]>([]);
  const [flowIdentityId, setFlowIdentityId] = useState("");
  const [flowRunBusy, setFlowRunBusy] = useState(false);
  const [flowCrossCheckResult, setFlowCrossCheckResult] = useState<any>(null);
  const [flowCrossCheckBusy, setFlowCrossCheckBusy] = useState(false);

  async function openFlow(t: any) {
    setPanel({ targetId: t.id, kind: "flow" });
    setFlowRecipeForm(blankFlowRecipe);
    setFlowStepsForm([{ ...blankFlowStep }]);
    setFlowEditingId(null);
    setFlowSelectedRecipe(null);
    setFlowRuns([]);
    setFlowIdentityId("");
    setFlowCrossCheckResult(null);
    try {
      const [recipesList, idsList] = await Promise.all([api.businessFlowRecipes(id, t.id), api.testIdentities(id, t.id)]);
      setFlowRecipes(recipesList);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  function addFlowStepRow() { setFlowStepsForm([...flowStepsForm, { ...blankFlowStep }]); }
  function removeFlowStepRow(i: number) { setFlowStepsForm(flowStepsForm.filter((_, idx) => idx !== i)); }
  function updateFlowStepRow(i: number, patch: any) {
    setFlowStepsForm(flowStepsForm.map((s, idx) => (idx === i ? { ...s, ...patch } : s)));
  }
  // Only the action and the field this action actually uses are ever sent - e.g. a "click" step never
  // carries a leftover "value" from when its row was briefly set to "fill".
  function flowStepsToJson() {
    return JSON.stringify(flowStepsForm.map((s) => {
      const out: any = { action: s.action };
      if (s.action === "click" || s.action === "fill") out.selector = s.selector;
      if (s.action === "fill") out.value = s.value;
      if (s.action === "waitForURL") out.pattern = s.pattern;
      return out;
    }));
  }
  async function saveFlowRecipe(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vFlow.check({ label: { label: "Label", value: flowRecipeForm.label } })) return;
    const payload = { label: flowRecipeForm.label, stepsJson: flowStepsToJson(), orderIdPath: flowRecipeForm.orderIdPath || "id" };
    const r = flowEditingId
      ? await run("panel", () => api.updateBusinessFlowRecipe(id, t.id, flowEditingId, payload), "Recipe updated.")
      : await run("panel", () => api.createBusinessFlowRecipe(id, t.id, payload), "Recipe saved.");
    if (r) {
      setFlowRecipeForm(blankFlowRecipe);
      setFlowStepsForm([{ ...blankFlowStep }]);
      setFlowEditingId(null);
      setFlowRecipes(await api.businessFlowRecipes(id, t.id));
    }
  }
  function editFlowRecipe(recipe: any) {
    setNotes({});
    setFlowEditingId(recipe.id);
    setFlowRecipeForm({ label: recipe.label, orderIdPath: recipe.orderIdPath });
    try {
      const steps = JSON.parse(recipe.stepsJson);
      setFlowStepsForm(steps.map((s: any) => ({ action: s.action, selector: s.selector || "", value: s.value || "", pattern: s.pattern || "" })));
    } catch {
      setFlowStepsForm([{ ...blankFlowStep }]);
    }
    scrollToPanel();
  }
  function cancelEditFlowRecipe() {
    setFlowEditingId(null);
    setFlowRecipeForm(blankFlowRecipe);
    setFlowStepsForm([{ ...blankFlowStep }]);
  }
  async function removeFlowRecipe(t: any, recipeId: string) {
    if (!confirm("Delete this recipe and all of its runs? This cannot be undone.")) return;
    await run("panel", () => api.deleteBusinessFlowRecipe(id, t.id, recipeId), "Recipe deleted.");
    setFlowRecipes(await api.businessFlowRecipes(id, t.id));
    if (flowSelectedRecipe?.id === recipeId) { setFlowSelectedRecipe(null); setFlowRuns([]); }
  }
  async function openFlowRuns(t: any, recipe: any) {
    setNotes({});
    setFlowSelectedRecipe(recipe);
    setFlowCrossCheckResult(null);
    setFlowIdentityId("");
    try {
      setFlowRuns(await api.businessFlowRuns(id, t.id, recipe.id));
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function startFlowRun(t: any) {
    if (!flowSelectedRecipe || !flowIdentityId) return;
    setNotes({});
    setFlowRunBusy(true);
    try {
      await api.startBusinessFlowRun(id, t.id, flowSelectedRecipe.id, flowIdentityId);
      setFlowRuns(await api.businessFlowRuns(id, t.id, flowSelectedRecipe.id));
    } catch (e: any) {
      say("panel", { err: e.message });
    } finally {
      setFlowRunBusy(false);
    }
  }
  async function refreshFlowRuns(t: any) {
    if (!flowSelectedRecipe) return;
    try { setFlowRuns(await api.businessFlowRuns(id, t.id, flowSelectedRecipe.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  // While any run of the currently-open recipe is queued or running, poll each one's own status every
  // ~2s so "Step 3/7: clicking Checkout…" updates live, same polling pattern the scan runs list uses.
  const flowRunsBusy = flowRuns.some((r) => r.status === "QUEUED" || r.status === "RUNNING");
  useEffect(() => {
    if (!flowRunsBusy) return;
    const t = setInterval(() => {
      const pending = flowRuns.filter((r) => r.status === "QUEUED" || r.status === "RUNNING");
      Promise.all(pending.map((r) => api.getBusinessFlowRun(r.id).catch(() => r))).then((updated) => {
        setFlowRuns((prev) => prev.map((r) => updated.find((u: any) => u.id === r.id) || r));
      });
    }, 2000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [flowRunsBusy, flowSelectedRecipe?.id]);
  function flowCanCrossCheck() {
    const succeeded = flowRuns.filter((r) => r.status === "SUCCEEDED" && r.extractedOrderId);
    return new Set(succeeded.map((r) => r.identityId)).size >= 2;
  }
  async function crossCheckFlow(t: any) {
    if (!flowSelectedRecipe) return;
    setNotes({});
    setFlowCrossCheckBusy(true);
    try {
      const r = await api.crossCheckBusinessFlowIdor(id, t.id, flowSelectedRecipe.id);
      setFlowCrossCheckResult(r);
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setFlowCrossCheckResult({ error: e.message });
    } finally {
      setFlowCrossCheckBusy(false);
    }
  }

  // ---- Upload probes (Phase 3 of the logic-testing engine; see PENTEST_COVERAGE_PLAN.md) ----
  const [uploadProbesList, setUploadProbesList] = useState<any[]>([]);
  const blankUpload = { label: "", uploadUrl: "", fieldName: "file", retrievalUrlTemplate: "", identityId: "" };
  const [uploadForm, setUploadForm] = useState(blankUpload);
  const vUpload = useValidation();
  const [uploadResult, setUploadResult] = useState<Record<string, any>>({});
  const [uploadBusy, setUploadBusy] = useState<string | null>(null);
  async function openUpload(t: any) {
    setPanel({ targetId: t.id, kind: "upload" });
    setUploadForm({
      ...blankUpload,
      uploadUrl: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/upload" : `https://${t.value}/upload`,
      retrievalUrlTemplate: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/uploads/{filename}" : `https://${t.value}/uploads/{filename}`,
    });
    setUploadResult({});
    try {
      const [probesList, idsList] = await Promise.all([api.uploadProbes(id, t.id), api.testIdentities(id, t.id)]);
      setUploadProbesList(probesList);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addUpload(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vUpload.check({
      label: { label: "Label", value: uploadForm.label },
      uploadUrl: { label: "Upload URL", value: uploadForm.uploadUrl },
      retrievalUrlTemplate: { label: "Retrieval URL template", value: uploadForm.retrievalUrlTemplate },
    })) return;
    const payload = { ...uploadForm, identityId: uploadForm.identityId || null };
    const r = await run("panel", () => api.createUploadProbe(id, t.id, payload), "Upload probe saved.");
    if (r) {
      setUploadForm({ ...blankUpload, uploadUrl: uploadForm.uploadUrl, retrievalUrlTemplate: uploadForm.retrievalUrlTemplate });
      setUploadProbesList(await api.uploadProbes(id, t.id));
    }
  }
  async function removeUpload(t: any, probeId: string) {
    await run("panel", () => api.deleteUploadProbe(id, t.id, probeId), "Upload probe removed.");
    setUploadProbesList(await api.uploadProbes(id, t.id));
  }
  async function runUpload(t: any, probeId: string) {
    setNotes({});
    setUploadBusy(probeId);
    try {
      const r = await api.runUploadProbe(id, t.id, probeId);
      setUploadResult({ ...uploadResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setUploadResult({ ...uploadResult, [probeId]: { error: e.message } });
    } finally {
      setUploadBusy(null);
    }
  }

  // ---- Business logic probes (Phase 4 of the logic-testing engine; see PENTEST_COVERAGE_PLAN.md) ----
  const [businessProbesList, setBusinessProbesList] = useState<any[]>([]);
  const blankBusiness = {
    label: "", requestUrl: "", httpMethod: "POST", bodyTemplate: '{\n  "productId": "p1",\n  "price": 99.99,\n  "quantity": 1\n}',
    tamperedField: "price", tamperedValue: "0.01", concurrency: 5, identityId: "",
  };
  const [businessForm, setBusinessForm] = useState(blankBusiness);
  const vBusiness = useValidation();
  const [businessResult, setBusinessResult] = useState<Record<string, any>>({});
  const [businessBusy, setBusinessBusy] = useState<string | null>(null);
  async function openBusiness(t: any) {
    setPanel({ targetId: t.id, kind: "business" });
    setBusinessForm({ ...blankBusiness, requestUrl: t.baseUrl ? t.baseUrl.replace(/\/$/, "") + "/checkout" : `https://${t.value}/checkout` });
    setBusinessResult({});
    try {
      const [probesList, idsList] = await Promise.all([api.businessProbes(id, t.id), api.testIdentities(id, t.id)]);
      setBusinessProbesList(probesList);
      setIdentities(idsList);
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addBusiness(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vBusiness.check({
      label: { label: "Label", value: businessForm.label },
      requestUrl: { label: "Request URL", value: businessForm.requestUrl },
      bodyTemplate: { label: "Body template", value: businessForm.bodyTemplate },
    })) return;
    const payload = {
      ...businessForm,
      identityId: businessForm.identityId || null,
      tamperedField: businessForm.tamperedField || null,
      tamperedValue: businessForm.tamperedField ? businessForm.tamperedValue : null,
      concurrency: Number(businessForm.concurrency) || 5,
    };
    const r = await run("panel", () => api.createBusinessProbe(id, t.id, payload), "Business logic probe saved.");
    if (r) {
      setBusinessForm({ ...blankBusiness, requestUrl: businessForm.requestUrl });
      setBusinessProbesList(await api.businessProbes(id, t.id));
    }
  }
  async function removeBusiness(t: any, probeId: string) {
    await run("panel", () => api.deleteBusinessProbe(id, t.id, probeId), "Business logic probe removed.");
    setBusinessProbesList(await api.businessProbes(id, t.id));
  }
  async function runBusiness(t: any, probeId: string) {
    setNotes({});
    setBusinessBusy(probeId);
    try {
      const r = await api.runBusinessProbe(id, t.id, probeId);
      setBusinessResult({ ...businessResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setBusinessResult({ ...businessResult, [probeId]: { error: e.message } });
    } finally {
      setBusinessBusy(null);
    }
  }

  // ---- Web attack probes (Phase 6: CORS/clickjacking/open-redirect/forwarded-host/SSTI/CRLF/SSRF/token-binding) ----
  const [webAttackProbesList, setWebAttackProbesList] = useState<any[]>([]);
  const blankWebAttack = {
    label: "", checkType: "CORS", url: "", httpMethod: "GET", bodyTemplate: "",
    targetField: "", targetLocation: "QUERY", probeValue: "",
  };
  const [webAttackForm, setWebAttackForm] = useState(blankWebAttack);
  const vWebAttack = useValidation();
  const [webAttackResult, setWebAttackResult] = useState<Record<string, any>>({});
  const [webAttackBusy, setWebAttackBusy] = useState<string | null>(null);
  async function openWebAttack(t: any) {
    setPanel({ targetId: t.id, kind: "webattack" });
    setWebAttackForm({ ...blankWebAttack, url: t.baseUrl ? t.baseUrl.replace(/\/$/, "") : `https://${t.value}` });
    setWebAttackResult({});
    try {
      setWebAttackProbesList(await api.webAttackProbes(id, t.id));
    } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addWebAttack(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vWebAttack.check({
      label: { label: "Label", value: webAttackForm.label },
      url: { label: "URL", value: webAttackForm.url },
    })) return;
    const payload = {
      ...webAttackForm,
      bodyTemplate: webAttackForm.bodyTemplate || null,
      targetField: webAttackForm.targetField || null,
      targetLocation: webAttackForm.targetField ? webAttackForm.targetLocation : null,
      probeValue: webAttackForm.probeValue || null,
    };
    const r = await run("panel", () => api.createWebAttackProbe(id, t.id, payload), "Web attack probe saved.");
    if (r) {
      setWebAttackForm({ ...blankWebAttack, url: webAttackForm.url });
      setWebAttackProbesList(await api.webAttackProbes(id, t.id));
    }
  }
  async function removeWebAttack(t: any, probeId: string) {
    await run("panel", () => api.deleteWebAttackProbe(id, t.id, probeId), "Web attack probe removed.");
    setWebAttackProbesList(await api.webAttackProbes(id, t.id));
  }
  async function runWebAttack(t: any, probeId: string) {
    setNotes({});
    setWebAttackBusy(probeId);
    try {
      const r = await api.runWebAttackProbe(id, t.id, probeId);
      setWebAttackResult({ ...webAttackResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setWebAttackResult({ ...webAttackResult, [probeId]: { error: e.message } });
    } finally {
      setWebAttackBusy(null);
    }
  }

  // ---- OTP / email-verification probes (see PENTEST_COVERAGE_PLAN.md) ----
  const [otpProbesList, setOtpProbesList] = useState<any[]>([]);
  const blankOtp = {
    label: "", sendOtpUrl: "", sendOtpMethod: "POST", sendOtpBodyTemplate: '{\n  "email": "test@example.com"\n}',
    verifyOtpUrl: "", verifyOtpMethod: "POST", verifyOtpBodyTemplate: '{\n  "email": "test@example.com",\n  "otp": "{{OTP}}"\n}',
    expiryWaitSeconds: 0,
  };
  const [otpForm, setOtpForm] = useState(blankOtp);
  const vOtp = useValidation();
  const [otpResult, setOtpResult] = useState<Record<string, any>>({});
  const [otpBusy, setOtpBusy] = useState<string | null>(null);
  async function openOtp(t: any) {
    setPanel({ targetId: t.id, kind: "otp" });
    setOtpForm(blankOtp);
    setOtpResult({});
    try { setOtpProbesList(await api.otpProbes(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  async function addOtp(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vOtp.check({
      label: { label: "Label", value: otpForm.label },
      verifyOtpUrl: { label: "Verify-OTP URL", value: otpForm.verifyOtpUrl },
      verifyOtpBodyTemplate: { label: "Verify-OTP body template", value: otpForm.verifyOtpBodyTemplate },
    })) return;
    if (!otpForm.verifyOtpBodyTemplate.includes("{{OTP}}")) {
      say("panel", { err: "Verify-OTP body template must contain the placeholder {{OTP}}." });
      return;
    }
    const payload = {
      ...otpForm,
      sendOtpUrl: otpForm.sendOtpUrl || null,
      sendOtpBodyTemplate: otpForm.sendOtpUrl ? otpForm.sendOtpBodyTemplate : null,
      expiryWaitSeconds: Number(otpForm.expiryWaitSeconds) || 0,
    };
    const r = await run("panel", () => api.createOtpProbe(id, t.id, payload), "OTP probe saved.");
    if (r) {
      setOtpForm(blankOtp);
      setOtpProbesList(await api.otpProbes(id, t.id));
    }
  }
  async function removeOtp(t: any, probeId: string) {
    await run("panel", () => api.deleteOtpProbe(id, t.id, probeId), "OTP probe removed.");
    setOtpProbesList(await api.otpProbes(id, t.id));
  }
  async function runOtp(t: any, probeId: string) {
    setNotes({});
    setOtpBusy(probeId);
    try {
      const r = await api.runOtpProbe(id, t.id, probeId);
      setOtpResult({ ...otpResult, [probeId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setOtpResult({ ...otpResult, [probeId]: { error: e.message } });
    } finally {
      setOtpBusy(null);
    }
  }

  // ---- Dependency scanning (Phase 6 of the logic-testing engine; see PENTEST_COVERAGE_PLAN.md) ----
  const [depsList, setDepsList] = useState<any[]>([]);
  const blankDeps = { label: "", manifestContent: "" };
  const [depsForm, setDepsForm] = useState(blankDeps);
  const vDeps = useValidation();
  const [depsResult, setDepsResult] = useState<Record<string, any>>({});
  const [depsBusy, setDepsBusy] = useState<string | null>(null);
  async function openDeps(t: any) {
    setPanel({ targetId: t.id, kind: "deps" });
    setDepsForm(blankDeps);
    setDepsResult({});
    try { setDepsList(await api.dependencyManifests(id, t.id)); } catch (e: any) { say("panel", { err: e.message }); }
  }
  function onDepsFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setDepsForm((f) => ({ ...f, manifestContent: String(reader.result || ""), label: f.label || file.name }));
    reader.readAsText(file);
  }
  async function addDeps(e: React.FormEvent, t: any) {
    e.preventDefault();
    setNotes({});
    if (!vDeps.check({
      label: { label: "Label", value: depsForm.label },
      manifestContent: { label: "package-lock.json content", value: depsForm.manifestContent },
    })) return;
    const r = await run("panel", () => api.createDependencyManifest(id, t.id, { ...depsForm, ecosystem: "NPM" }), "Manifest uploaded.");
    if (r) { setDepsForm(blankDeps); setDepsList(await api.dependencyManifests(id, t.id)); }
  }
  async function removeDeps(t: any, manifestId: string) {
    await run("panel", () => api.deleteDependencyManifest(id, t.id, manifestId), "Manifest removed.");
    setDepsList(await api.dependencyManifests(id, t.id));
  }
  async function runDeps(t: any, manifestId: string) {
    setNotes({});
    setDepsBusy(manifestId);
    try {
      const r = await api.runDependencyManifest(id, t.id, manifestId);
      setDepsResult({ ...depsResult, [manifestId]: r });
      load(); // refresh Findings: even a clean/needs-review result is now recorded there
    } catch (e: any) {
      setDepsResult({ ...depsResult, [manifestId]: { error: e.message } });
    } finally {
      setDepsBusy(null);
    }
  }

  async function createAuth(e: React.FormEvent) {
    e.preventDefault();
    setNotes({});
    const okFields = vA.check({
      title: { label: "Title", value: aForm.title },
      approverName: { label: "Client approver name", value: aForm.approverName },
      approverContact: { label: "Approver contact", value: aForm.approverContact },
      emergencyContact: { label: "Emergency contact", value: aForm.emergencyContact },
      evidenceRef: { label: "Evidence of approval", value: aForm.evidenceRef },
      windowStart: { label: "Testing starts", value: aForm.windowStart },
      windowEnd: { label: "Testing ends", value: aForm.windowEnd },
      methods: { label: "Permitted methods", value: aForm.methods },
      targetIds: { label: "Targets in scope", value: aForm.targetIds },
    });
    if (!okFields) return;
    if (new Date(aForm.windowEnd) <= new Date(aForm.windowStart)) {
      say("authForm", { err: "Testing ends must be after Testing starts." });
      return;
    }
    const payload = {
      title: aForm.title, approverName: aForm.approverName, approverContact: aForm.approverContact,
      emergencyContact: aForm.emergencyContact, evidenceRef: aForm.evidenceRef,
      permittedMethods: aForm.methods, targetIds: aForm.targetIds, allowActive: aForm.allowActive, allowAuthenticated: aForm.allowAuthenticated,
      excludedAssets: aForm.excluded.split(",").map((s) => s.trim()).filter(Boolean),
      windowStart: toIso(aForm.windowStart), windowEnd: toIso(aForm.windowEnd),
    };
    const r = await run("authForm", () => api.createAuthorization(id, payload), "Authorization drafted. Submit it for approval.");
    if (r) setAForm(blank);
  }
  const toggle = (list: string[], v: string) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v]);
  const setA = (k: string, val: any) => { setAForm({ ...aForm, [k]: val }); vA.clear(k); };

  async function startScan(e: React.FormEvent) {
    e.preventDefault();
    setNotes({});
    if (!vS.check({ targetId: { label: "Target", value: scan.targetId } })) return;
    const r = await run("scan", () => api.scan(id, scan));
    if (r) say("scan", { ok: `Scan queued (${r.effectiveMode}): ${r.scanRunIds.length} run(s). Progress appears under "Scans" below.` });
  }

  const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
  const sortedFindings = [...findings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
  const [openFinding, setOpenFinding] = useState<string | null>(null);

  if (!ready) return null;
  const mr = { marginTop: 14 } as const;

  return (
    <main className="page">
      <Link href="/" className="back">← Engagements</Link>
      <Msg err={loadErr} />
      {engagement && (
        <>
          <h1>{engagement.name}</h1>
          <p style={{ color: colors.muted, margin: "4px 0 0", display: "flex", gap: 10, alignItems: "center" }}>
            <Badge text={engagement.state} /> {engagement.environment}
          </p>
        </>
      )}

      {dash && (
        <Card title="Status">
          <Grid min={150}>
            <Stat label="Open findings" value={dash.summary.open} />
            <Stat label="Critical + High open" value={(dash.summary.openBySeverity.CRITICAL || 0) + (dash.summary.openBySeverity.HIGH || 0)}
                  color={(dash.summary.openBySeverity.CRITICAL || 0) + (dash.summary.openBySeverity.HIGH || 0) ? colors.bad : colors.ok} />
            <Stat label="Fixed, awaiting retest" value={dash.summary.awaitingRetest} color={colors.accent} />
            <Stat label="Resolved" value={dash.summary.resolved} color={colors.ok} />
            {canWork && <Stat label="Candidates to review" value={dash.summary.candidates} color={colors.warn} />}
          </Grid>
          <div style={{ marginTop: 14 }}><SeverityBars counts={dash.summary.openBySeverity} /></div>
        </Card>
      )}

      <div className="step-tabs">
        {([{ n: 1, label: "Targets" }, { n: 2, label: "Written authorizations" },
          { n: 3, label: "Scans" }] as { n: number; label: string }[]).map((s) => (
          <button key={s.n} type="button" onClick={() => setStepTab(s.n)}
                  className={`step-tab${stepTab === s.n ? " active" : ""}`}>
            <span className="step">{s.n}</span> {s.label}
          </button>
        ))}
      </div>

      {/* ---------------- Targets ---------------- */}
      {stepTab === 1 && (
      <Card step={1} title="Targets">
        <p className="help">
          Register a domain, IP or small range (/24 or smaller). Private, loopback, metadata and server addresses are refused.
          Registering a target gives <b>no</b> permission to scan it - a signed authorization covering it is still required.
        </p>
        <div className="table-wrap">
          <table style={{ fontSize: 13 }}>
            <thead><tr><th>Target</th><th>Kind</th><th></th></tr></thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id} style={{ borderTop: `1px solid ${colors.border}` }}>
                  <td><b>{t.value}</b>{t.label ? <span style={{ color: colors.muted }}> · {t.label}</span> : null}
                    {t.baseUrl && <div style={{ color: colors.muted, fontSize: 12 }}>{t.baseUrl}</div>}</td>
                  <td>{t.kind}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    {canWork && <Btn small kind="ghost" onClick={() => { setGateResult(null); setDnsResult(null); setNotes({}); setPanel({ targetId: t.id, kind: "gate" }); }}>Gate check</Btn>}
                    {canWork && <Btn small onClick={() => { setNotes({}); openRunAll(t); }}>Run everything</Btn>}
                    {canWork && t.kind !== "CIDR" && (
                      <Menu label="Setup">
                        <MenuItem onClick={() => { setNotes({}); openRecon(t); }}>Browser recon</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openInventory(t); }}>API inventory</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openCreds(t); }}>Login &amp; API</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openIdentities(t); }}>Test identities</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openDeps(t); }}>Dependency scan</MenuItem>
                      </Menu>
                    )}
                    {canWork && t.kind === "CIDR" && <Btn small kind="ghost" onClick={() => { setNotes({}); openDeps(t); }}>Dependency scan</Btn>}
                    {canWork && t.kind !== "CIDR" && (
                      <Menu label="Access control">
                        <MenuItem onClick={() => { setNotes({}); openIdor(t); }}>IDOR probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openFlow(t); }}>Guided flow</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openIdEnum(t); }}>Id enumeration probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openPrivEsc(t); }}>Privilege escalation probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openAuthBypass(t); }}>No-session auth bypass probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openErrorDisclosure(t); }}>Error disclosure probes</MenuItem>
                      </Menu>
                    )}
                    {canWork && t.kind !== "CIDR" && (
                      <Menu label="Business logic">
                        <MenuItem onClick={() => { setNotes({}); openUpload(t); }}>Upload probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openBusiness(t); }}>Business logic probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openRegistration(t); }}>Registration abuse probes</MenuItem>
                        <MenuItem onClick={() => { setNotes({}); openOtp(t); }}>OTP probes</MenuItem>
                      </Menu>
                    )}
                    {canWork && t.kind !== "CIDR" && (
                      <Menu label="Web attacks">
                        <MenuItem onClick={() => { setNotes({}); openWebAttack(t); }}>CORS / clickjacking / redirect / SSTI / CRLF / SSRF / token binding</MenuItem>
                      </Menu>
                    )}
                  </td>
                </tr>
              ))}
              {targets.length === 0 && <tr><td colSpan={3}><Empty>No targets yet.</Empty></td></tr>}
            </tbody>
          </table>
        </div>

        {panel && (() => {
          const t = targets.find((x) => x.id === panel.targetId);
          if (!t) return null;
          return (
            <div className="panel-inline" id="active-panel">
              <strong>{t.value}</strong>
              <Msg err={n("panel").err} ok={n("panel").ok} />
              {panel.kind === "runall" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Run everything.</b> Queues WEB + API + TLS scans (or NETWORK for an address range) at whatever
                    mode the signed authorization actually allows. Pick a test identity to also include a login test,
                    AUTH-11/12/13 (JWT tamper, logout reuse, sensitive-data-in-response) and the default-credentials
                    check. Leave no identity selected and the engine first tries a zero-credential login crack
                    (guessing a common username and password against an auto-discovered login endpoint) before
                    asking for a sample identity. OTP, IDOR, id-enumeration, upload and business-logic probes still
                    need their own endpoint set up first (see the buttons below) — this cannot guess those safely.
                  </p>
                  <div className="row">
                    <select style={{ width: 220 }} value={runAllIdentityId} onChange={(e) => setRunAllIdentityId(e.target.value)}>
                      <option value="">No test identity (try a zero-credential crack)</option>
                      {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                    </select>
                    <Btn small disabled={runAllBusy} onClick={() => runAll(t)}>{runAllBusy ? "Running…" : "Run everything"}</Btn>
                    <Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn>
                  </div>
                  {runAllResult && (
                    <div style={{ marginTop: 10 }}>
                      {runAllResult.error ? (
                        <div style={{ color: colors.bad }}>{runAllResult.error}</div>
                      ) : (
                        <>
                          {runAllResult.autoCreatedIdentityId && (
                            <p style={{ color: colors.ok, fontWeight: 600, margin: "0 0 8px" }}>
                              Login cracked automatically — a test identity was created so the checks below could run against it.
                            </p>
                          )}
                          {runAllResult.needsCredentials && (
                            <div style={{ margin: "0 0 8px" }}>
                              <p style={{ color: colors.warn, fontWeight: 600, margin: "0 0 6px" }}>
                                Could not crack the login automatically. Please provide a sample test identity so the rest can be checked.
                              </p>
                              <Btn small onClick={() => { setRunAllPendingAfterIdentity(true); openIdentities(t); }}>Add a test identity</Btn>
                            </div>
                          )}
                          {runAllResult.steps.map((s: any, i: number) => (
                            <div key={i} style={{ display: "flex", gap: 8, alignItems: "baseline", marginBottom: 2 }}>
                              <span style={{ color: s.ok ? colors.ok : colors.bad, fontWeight: 600, minWidth: 40 }}>{s.ok ? "OK" : "—"}</span>
                              <span><b>{s.step}</b>{s.detail ? ` — ${s.detail}` : ""}</span>
                            </div>
                          ))}
                        </>
                      )}
                    </div>
                  )}
                </div>
              )}
              {panel.kind === "recon" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Browser recon.</b> A headless browser navigates the target read-only (never submits a form
                    besides the one optional login step, never follows a link off the target's own origin) and
                    records every page it visited and every API-looking request it observed. Any secret-looking
                    value in frontend JS or insecure browser-storage key is recorded by NAME/TYPE only, never by
                    its value — those show up as normal Findings.
                  </p>
                  <div className="row">
                    <select style={{ width: 220 }} value={reconIdentityId} onChange={(e) => setReconIdentityId(e.target.value)}>
                      <option value="">No identity (unauthenticated crawl)</option>
                      {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                    </select>
                    <Btn small disabled={reconBusy} onClick={() => startReconCrawl(t)}>{reconBusy ? "Starting…" : "Start crawl"}</Btn>
                    <Btn small kind="ghost" onClick={() => refreshRecon(t)}>Refresh</Btn>
                    <Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn>
                  </div>

                  {reconCrawls.length === 0 && <p style={{ color: colors.muted, margin: "10px 0 0" }}>No recon crawls yet.</p>}
                  {reconCrawls.length > 0 && (
                    <table style={{ marginTop: 10, width: "100%", fontSize: 12 }}>
                      <thead><tr><th style={{ textAlign: "left" }}>Started</th><th style={{ textAlign: "left" }}>Status</th>
                        <th>Pages</th><th>Endpoints</th><th /></tr></thead>
                      <tbody>
                        {reconCrawls.map((c) => (
                          <tr key={c.id}>
                            <td>{fmt(c.startedAt || c.createdAt)}</td>
                            <td><Badge text={c.status} /></td>
                            <td style={{ textAlign: "center" }}>{c.pagesDiscovered}</td>
                            <td style={{ textAlign: "center" }}>{c.endpointsDiscovered}</td>
                            <td style={{ textAlign: "right" }}>
                              <Btn small kind="ghost" onClick={() => viewReconCrawl(c)}>View</Btn>{" "}
                              <Btn small kind="danger" onClick={() => deleteReconCrawl(t, c)}>Delete</Btn>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                  {reconSelected && reconSelected.errorSummary && (
                    <div style={{ color: colors.bad, marginTop: 10 }}>{reconSelected.errorSummary}</div>
                  )}
                  {reconSelected && (reconSelected.status === "QUEUED" || reconSelected.status === "RUNNING") && (
                    <LiveFrame kind="recon" id={reconSelected.id} active />
                  )}
                  {reconSelected && (
                    <>
                      <div className="row" style={{ marginTop: 10 }}>
                        <b>Discovered pages ({reconPages.length})</b>
                        <Btn small kind="ghost" onClick={downloadReconExport}>Export JSON</Btn>
                      </div>
                      {reconPages.length === 0 && <p style={{ color: colors.muted, margin: "4px 0" }}>None yet.</p>}
                      {reconPages.length > 0 && (
                        <table style={{ width: "100%", fontSize: 12, marginBottom: 10 }}>
                          <thead><tr><th style={{ textAlign: "left" }}>URL</th><th style={{ textAlign: "left" }}>Title</th><th>Forms</th></tr></thead>
                          <tbody>
                            {reconPages.map((p) => (
                              <tr key={p.id}><td style={{ wordBreak: "break-all" }}>{p.url}</td><td>{p.title}</td>
                                <td style={{ textAlign: "center" }}>{p.formsCount}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                      <b>Discovered endpoints ({reconEndpoints.length})</b>
                      {reconEndpoints.length === 0 && <p style={{ color: colors.muted, margin: "4px 0" }}>None yet.</p>}
                      {reconEndpoints.length > 0 && (
                        <table style={{ width: "100%", fontSize: 12 }}>
                          <thead><tr><th style={{ textAlign: "left" }}>Method</th><th style={{ textAlign: "left" }}>URL</th>
                            <th>Status</th><th>Auth</th><th /></tr></thead>
                          <tbody>
                            {reconEndpoints.map((e) => (
                              <tr key={e.id}><td>{e.method}</td><td style={{ wordBreak: "break-all" }}>{e.url}</td>
                                <td style={{ textAlign: "center" }}>{e.responseStatus ?? "—"}</td>
                                <td style={{ textAlign: "center" }}>{e.authIndicator ? "yes" : "no"}</td>
                                <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                                  <Btn small kind="ghost" onClick={() => useEndpointInIdor(t, e)}>Use in IDOR probe</Btn>
                                  <Btn small kind="ghost" onClick={() => useEndpointInBusiness(t, e)}>Use in business probe</Btn>
                                </td></tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </>
                  )}
                </div>
              )}
              {panel.kind === "inventory" && (
                <div className="panel-inline" id="active-panel">
                  <strong>{t.value}</strong>
                  <p className="help">
                    <b>API inventory.</b> One row per endpoint ever observed on this target by Browser recon
                    (deduplicated across crawls). "Resource-based" means it was seen on an authenticated call
                    with a real id-shaped path segment — only those can be auto-suggested as an IDOR probe;
                    a session-scoped endpoint with no id in its URL (e.g. "my cart") can't be.
                  </p>
                  <div className="row" style={{ marginTop: 6 }}>
                    <Btn small kind="ghost" onClick={() => openInventory(t)}>Refresh</Btn>
                    <Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn>
                  </div>
                  <div className="row" style={{ marginTop: 10, flexWrap: "wrap", gap: 8 }}>
                    <span style={{ fontSize: 12, color: colors.muted }}>
                      {inventory.length} total · {inventory.filter((e) => e.authIndicator).length} authenticated ·{" "}
                      {inventory.filter((e) => e.resourceBased).length} resource-based ·{" "}
                      {inventory.filter((e) => e.stateChanging).length} state-changing
                    </span>
                  </div>
                  <div className="row" style={{ marginTop: 6, flexWrap: "wrap", gap: 6 }}>
                    <select value={inventoryFilters.method} onChange={(e) => setInventoryFilters({ ...inventoryFilters, method: e.target.value })}>
                      <option value="">All methods</option>
                      {Array.from(new Set(inventory.map((e) => e.method))).map((m) => <option key={m} value={m}>{m}</option>)}
                    </select>
                    <select value={inventoryFilters.auth} onChange={(e) => setInventoryFilters({ ...inventoryFilters, auth: e.target.value })}>
                      <option value="">Auth: any</option>
                      <option value="yes">Authenticated</option>
                      <option value="no">Public</option>
                    </select>
                    <select value={inventoryFilters.resourceBased} onChange={(e) => setInventoryFilters({ ...inventoryFilters, resourceBased: e.target.value })}>
                      <option value="">Resource-based: any</option>
                      <option value="yes">Resource-based</option>
                      <option value="no">Not resource-based</option>
                    </select>
                    <select value={inventoryFilters.stateChanging} onChange={(e) => setInventoryFilters({ ...inventoryFilters, stateChanging: e.target.value })}>
                      <option value="">Method type: any</option>
                      <option value="yes">State-changing</option>
                      <option value="no">Read-only</option>
                    </select>
                  </div>

                  {filteredInventory().length === 0 && <p style={{ color: colors.muted, margin: "10px 0" }}>No endpoints match.</p>}
                  {filteredInventory().length > 0 && (
                    <table style={{ width: "100%", fontSize: 12, marginTop: 10 }}>
                      <thead><tr><th style={{ textAlign: "left" }}>Method</th><th style={{ textAlign: "left" }}>URL</th>
                        <th>Auth</th><th>Resource</th><th>Write</th><th>Owner identity</th><th>IDOR status</th><th /></tr></thead>
                      <tbody>
                        {filteredInventory().map((e) => {
                          const owner = identities.find((i) => i.id === e.ownerIdentityId);
                          const form = suggestForm[e.id] || { identityBId: "", resourceIdB: "" };
                          return (
                            <tr key={e.id}>
                              <td>{e.method}</td>
                              <td style={{ wordBreak: "break-all" }}>{e.url}</td>
                              <td style={{ textAlign: "center" }}>{e.authIndicator ? "yes" : "no"}</td>
                              <td style={{ textAlign: "center" }}>{e.resourceBased ? "yes" : "no"}</td>
                              <td style={{ textAlign: "center" }}>{e.stateChanging ? "yes" : "no"}</td>
                              <td>{owner ? owner.label : "—"}</td>
                              <td><Badge text={e.idorStatus} /></td>
                              <td style={{ whiteSpace: "nowrap" }}>
                                {e.resourceBased ? (
                                  <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
                                    <select style={{ width: 110 }} value={form.identityBId}
                                            onChange={(ev) => setSuggestForm({ ...suggestForm, [e.id]: { ...form, identityBId: ev.target.value } })}>
                                      <option value="">Identity B</option>
                                      {identities.filter((i) => i.id !== e.ownerIdentityId).map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                                    </select>
                                    <input style={{ width: 90 }} placeholder="B's own id"
                                           value={form.resourceIdB}
                                           onChange={(ev) => setSuggestForm({ ...suggestForm, [e.id]: { ...form, resourceIdB: ev.target.value } })} />
                                    <Btn small kind="ghost" disabled={!form.identityBId || !form.resourceIdB.trim()}
                                         onClick={() => suggestIdor(t, e)}>Suggest IDOR probe</Btn>
                                  </div>
                                ) : (
                                  <span title="Not a resource-scoped endpoint (no authenticated id-shaped path segment observed)."
                                        style={{ color: colors.muted, fontSize: 11 }}>not resource-scoped</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
              {panel.kind === "creds" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Authenticated scan.</b> One header (for example <code>Authorization: Bearer …</code> or a <code>Cookie</code>) that the
                    client gave us for a <b>test account</b>. It is stored encrypted, can never be read back, and is used only when a signed
                    authorization allows authenticated testing. Use a low-privilege test account, never a real admin.
                  </p>
                  <div style={{ marginBottom: 10 }}>
                    Current: {cred?.present ? <b>{cred.headerName} (value hidden), set by {cred.createdBy}</b> : "none"}{" "}
                    {cred?.present && <Btn small kind="ghost" onClick={() => removeCred(t)}>Remove</Btn>}
                  </div>
                  <form onSubmit={(e) => saveCred(e, t)} noValidate>
                    <Grid min={220}>
                      <Field label="Header name" required error={vC.errors.name}><input value={credForm.name} onChange={(e) => { setCredForm({ ...credForm, name: e.target.value }); vC.clear("name"); }} /></Field>
                      <Field label="Header value" required error={vC.errors.value}><input type="password" autoComplete="off" value={credForm.value} onChange={(e) => { setCredForm({ ...credForm, value: e.target.value }); vC.clear("value"); }} /></Field>
                    </Grid>
                    <div style={{ marginTop: 10 }}><Btn type="submit" small disabled={!credForm.name.trim() || !credForm.value.trim()}>Save credential</Btn></div>
                  </form>
                  <div className="sep">
                    <p className="help">
                      <b>API definition (OpenAPI / Swagger).</b> Must be on this target&apos;s own host. Used by the ACTIVE API scan only
                      (ZAP API scan); the passive API check does not need it.
                    </p>
                    <form onSubmit={(e) => saveOpenApi(e, t)} style={{ display: "flex", gap: 8 }}>
                      <input placeholder={`https://${t.value}/openapi.json`} value={openApiUrl} onChange={(e) => setOpenApiUrl(e.target.value)} />
                      <Btn type="submit" small>Save</Btn>
                    </form>
                  </div>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "identities" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Test accounts (logic testing).</b> Store two or more accounts on this target&apos;s own login — for example
                    &quot;User A&quot; and &quot;User B&quot; — so later authorization/IDOR checks can act as each one and compare what they can
                    see. The password is encrypted and can never be read back. Using one to log in needs a signed authorization that
                    allows <b>authenticated</b> testing, same as a scan credential.
                  </p>
                  {identities.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No test identities yet.</p>}
                  {identities.map((idt) => (
                    <div key={idt.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{idt.label}</b> <span style={{ color: colors.muted }}>— {idt.username} · {idt.loginUrl} · {idt.sessionType}</span>
                      {idt.probeUrl && <div style={{ color: colors.muted, fontSize: 12 }}>Probe: {idt.probeUrl}{idt.logoutUrl ? ` · Logout (${idt.logoutMethod}): ${idt.logoutUrl}` : ""}</div>}
                      <div style={{ marginTop: 4, display: "flex", gap: 6, alignItems: "center" }}>
                        <input placeholder="Rename to…" style={{ width: 120 }}
                               value={renameLabel[idt.id] || ""}
                               onChange={(e) => setRenameLabel({ ...renameLabel, [idt.id]: e.target.value })} />
                        <Btn small kind="ghost" disabled={!(renameLabel[idt.id] || "").trim()} onClick={() => renameIdentity(t, idt.id)}>Rename</Btn>
                      </div>
                      <div style={{ marginTop: 4, display: "flex", gap: 6, alignItems: "center" }}>
                        <span style={{ color: colors.muted, fontSize: 12 }}>Token path: {idt.tokenPath || "—"}</span>
                        <input placeholder='e.g. "data.access_token"' style={{ width: 160 }}
                               value={editTokenPath[idt.id] || ""}
                               onChange={(e) => setEditTokenPath({ ...editTokenPath, [idt.id]: e.target.value })} />
                        <Btn small kind="ghost" disabled={!(editTokenPath[idt.id] || "").trim()} onClick={() => saveTokenPath(t, idt)}>Save</Btn>
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" onClick={() => openEditIdentity(idt)}>Edit</Btn>
                        <Btn small kind="ghost" onClick={() => tryLogin(t, idt.id)}>Test login</Btn>
                        <Btn small kind="ghost" disabled={authChecksBusy === idt.id} onClick={() => runAuthChecks(t, idt.id)}>
                          {authChecksBusy === idt.id ? "Running…" : "Run auth checks (AUTH-02, 03, 11, 12)"}
                        </Btn>
                        <Btn small kind="ghost" disabled={defaultCredsBusy === idt.id} onClick={() => runDefaultCreds(t, idt.id)}>
                          {defaultCredsBusy === idt.id ? "Checking…" : "Try default credentials (NET-07)"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeIdentity(t, idt.id)}>Remove</Btn>
                      </div>
                      {defaultCredsResult[idt.id] && (
                        <div style={{ marginTop: 4, fontSize: 12 }}>
                          {defaultCredsResult[idt.id].error ? (
                            <div style={{ color: colors.bad }}>{defaultCredsResult[idt.id].error}</div>
                          ) : defaultCredsResult[idt.id].checks.map((c: any) => (
                            <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                              <span style={{
                                color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                fontWeight: 600, minWidth: 130,
                              }}>{c.verdict.replace("_", " ")}</span>
                              <span>{c.description || c.title}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {loginResult[idt.id] && (
                        <div style={{ marginTop: 4, color: loginResult[idt.id].error || loginResult[idt.id].success === false ? colors.bad : colors.ok }}>
                          {loginResult[idt.id].error || loginResult[idt.id].detail}
                        </div>
                      )}
                      {authCheckResult[idt.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {authCheckResult[idt.id].error ? (
                            <div style={{ color: colors.bad }}>{authCheckResult[idt.id].error}</div>
                          ) : (
                            <>
                              {authCheckResult[idt.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {authCheckResult[idt.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {authCheckResult[idt.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addIdentity(e, t)} noValidate className="sep">
                    <strong>Add a test identity</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vI.errors.label} hint="e.g. User A, Admin">
                        <input value={idForm.label} onChange={(e) => { setIdForm({ ...idForm, label: e.target.value }); vI.clear("label"); }} />
                      </Field>
                      <Field label="Login URL" required error={vI.errors.loginUrl} hint="Must be on this target's own host">
                        <input value={idForm.loginUrl} onChange={(e) => { setIdForm({ ...idForm, loginUrl: e.target.value }); vI.clear("loginUrl"); }} />
                      </Field>
                      <Field label="Username" required error={vI.errors.username}>
                        <input value={idForm.username} onChange={(e) => { setIdForm({ ...idForm, username: e.target.value }); vI.clear("username"); }} />
                      </Field>
                      <Field label="Password" required error={vI.errors.password}>
                        <input type="password" autoComplete="off" value={idForm.password} onChange={(e) => { setIdForm({ ...idForm, password: e.target.value }); vI.clear("password"); }} />
                      </Field>
                      <Field label="Username field name" hint="JSON field the login API expects">
                        <input value={idForm.usernameField} onChange={(e) => setIdForm({ ...idForm, usernameField: e.target.value })} />
                      </Field>
                      <Field label="Password field name">
                        <input value={idForm.passwordField} onChange={(e) => setIdForm({ ...idForm, passwordField: e.target.value })} />
                      </Field>
                      <Field label="Session type">
                        <select value={idForm.sessionType} onChange={(e) => setIdForm({ ...idForm, sessionType: e.target.value })}>
                          <option value="HEADER_BEARER">Token in JSON response (Bearer)</option>
                          <option value="COOKIE">Session cookie</option>
                        </select>
                      </Field>
                      {idForm.sessionType === "HEADER_BEARER" && (
                        <Field label="Token path" hint='Dot-path in the JSON response, e.g. "token" or "data.token"'>
                          <input value={idForm.tokenPath} onChange={(e) => setIdForm({ ...idForm, tokenPath: e.target.value })} />
                        </Field>
                      )}
                    </Grid>
                    <div className="sep">
                      <p className="help" style={{ marginTop: 0 }}>
                        Optional, needed only for <b>Run auth checks</b> below: a GET endpoint that requires authentication (used to
                        tell whether a session still works) and the endpoint that ends the session.
                      </p>
                      <Grid min={200}>
                        <Field label="Probe URL" hint="GET endpoint that requires authentication, e.g. /api/me">
                          <input value={idForm.probeUrl} onChange={(e) => setIdForm({ ...idForm, probeUrl: e.target.value })} />
                        </Field>
                        <Field label="Logout URL">
                          <input value={idForm.logoutUrl} onChange={(e) => setIdForm({ ...idForm, logoutUrl: e.target.value })} />
                        </Field>
                        <Field label="Logout method">
                          <select value={idForm.logoutMethod} onChange={(e) => setIdForm({ ...idForm, logoutMethod: e.target.value })}>
                            <option value="POST">POST</option>
                            <option value="GET">GET</option>
                          </select>
                        </Field>
                      </Grid>
                    </div>
                    <div className="sep">
                      <p className="help" style={{ marginTop: 0 }}>
                        Optional: only set this if the login above is <b>not</b> the final step — some sites send a real, dynamic
                        OTP/MFA code (email, SMS, authenticator) after username+password succeeds. The code itself is never stored
                        or guessed here; <b>Test login</b> will prompt for it right when it's needed.
                      </p>
                      <Grid min={200}>
                        <Field label="OTP verify URL" hint="Second-step endpoint the OTP code is submitted to">
                          <input value={idForm.otpVerifyUrl} onChange={(e) => setIdForm({ ...idForm, otpVerifyUrl: e.target.value })} />
                        </Field>
                        <Field label="OTP field name" hint='JSON field the code is sent under, e.g. "otp"'>
                          <input value={idForm.otpField} onChange={(e) => setIdForm({ ...idForm, otpField: e.target.value })} />
                        </Field>
                        <Field label="Challenge field (optional)" hint={'Dot-path in step 1\'s response to a value some sites require echoed back, e.g. "data.otpToken"'}>
                          <input value={idForm.otpChallengeField} onChange={(e) => setIdForm({ ...idForm, otpChallengeField: e.target.value })} />
                        </Field>
                        <Field label="Challenge request field (optional)" hint="Field name to resend that value under in step 2; defaults to the challenge field's own name">
                          <input value={idForm.otpChallengeRequestField} onChange={(e) => setIdForm({ ...idForm, otpChallengeRequestField: e.target.value })} />
                        </Field>
                      </Grid>
                    </div>
                    <div style={mr}><Btn type="submit" small disabled={!idForm.label.trim() || !idForm.loginUrl.trim() || !idForm.username.trim() || !idForm.password.trim()}>Save identity</Btn></div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                  {editingIdentity && (
                    <Modal title={`Edit identity — ${editingIdentity.label}`} onClose={() => setEditingIdentity(null)}>
                      <Grid min={200}>
                        <Field label="Label" required error={vE.errors.label} hint="e.g. User A, Admin">
                          <input value={editForm.label} onChange={(e) => { setEditForm({ ...editForm, label: e.target.value }); vE.clear("label"); }} />
                        </Field>
                        <Field label="Login URL" required error={vE.errors.loginUrl} hint="Must be on this target's own host">
                          <input value={editForm.loginUrl} onChange={(e) => { setEditForm({ ...editForm, loginUrl: e.target.value }); vE.clear("loginUrl"); }} />
                        </Field>
                        <Field label="Username" required error={vE.errors.username}>
                          <input value={editForm.username} onChange={(e) => { setEditForm({ ...editForm, username: e.target.value }); vE.clear("username"); }} />
                        </Field>
                        <Field label="Password" hint="Leave blank to keep the current password">
                          <input type="password" autoComplete="off" value={editForm.password} onChange={(e) => setEditForm({ ...editForm, password: e.target.value })} />
                        </Field>
                        <Field label="Username field name" hint="JSON field the login API expects">
                          <input value={editForm.usernameField} onChange={(e) => setEditForm({ ...editForm, usernameField: e.target.value })} />
                        </Field>
                        <Field label="Password field name">
                          <input value={editForm.passwordField} onChange={(e) => setEditForm({ ...editForm, passwordField: e.target.value })} />
                        </Field>
                        <Field label="Session type">
                          <select value={editForm.sessionType} onChange={(e) => setEditForm({ ...editForm, sessionType: e.target.value })}>
                            <option value="HEADER_BEARER">Token in JSON response (Bearer)</option>
                            <option value="COOKIE">Session cookie</option>
                          </select>
                        </Field>
                        {editForm.sessionType === "HEADER_BEARER" && (
                          <Field label="Token path" hint='Dot-path in the JSON response, e.g. "token" or "data.token"'>
                            <input value={editForm.tokenPath} onChange={(e) => setEditForm({ ...editForm, tokenPath: e.target.value })} />
                          </Field>
                        )}
                      </Grid>
                      <div className="sep">
                        <p className="help" style={{ marginTop: 0 }}>
                          Optional, needed only for <b>Run auth checks</b>: a GET endpoint that requires authentication and the
                          endpoint that ends the session.
                        </p>
                        <Grid min={200}>
                          <Field label="Probe URL" hint="GET endpoint that requires authentication, e.g. /api/me">
                            <input value={editForm.probeUrl} onChange={(e) => setEditForm({ ...editForm, probeUrl: e.target.value })} />
                          </Field>
                          <Field label="Logout URL">
                            <input value={editForm.logoutUrl} onChange={(e) => setEditForm({ ...editForm, logoutUrl: e.target.value })} />
                          </Field>
                          <Field label="Logout method">
                            <select value={editForm.logoutMethod} onChange={(e) => setEditForm({ ...editForm, logoutMethod: e.target.value })}>
                              <option value="POST">POST</option>
                              <option value="GET">GET</option>
                            </select>
                          </Field>
                        </Grid>
                      </div>
                      <div className="sep">
                        <p className="help" style={{ marginTop: 0 }}>
                          Optional: only set this if login is <b>not</b> the final step - some sites send a real, dynamic OTP/MFA
                          code after username+password succeeds. The code is never stored or guessed here; <b>Test login</b> will
                          prompt for it right when it's needed.
                        </p>
                        <Grid min={200}>
                          <Field label="OTP verify URL" hint="Second-step endpoint the OTP code is submitted to">
                            <input value={editForm.otpVerifyUrl} onChange={(e) => setEditForm({ ...editForm, otpVerifyUrl: e.target.value })} />
                          </Field>
                          <Field label="OTP field name" hint='JSON field the code is sent under, e.g. "otp"'>
                            <input value={editForm.otpField} onChange={(e) => setEditForm({ ...editForm, otpField: e.target.value })} />
                          </Field>
                          <Field label="Challenge field (optional)" hint={"Dot-path in step 1's response to a value some sites require echoed back"}>
                            <input value={editForm.otpChallengeField} onChange={(e) => setEditForm({ ...editForm, otpChallengeField: e.target.value })} />
                          </Field>
                          <Field label="Challenge request field (optional)" hint="Field name to resend that value under in step 2">
                            <input value={editForm.otpChallengeRequestField} onChange={(e) => setEditForm({ ...editForm, otpChallengeRequestField: e.target.value })} />
                          </Field>
                        </Grid>
                      </div>
                      <div style={{ ...mr, marginTop: 10 }}>
                        <Btn small onClick={() => saveIdentityEdit(t)}>Save changes</Btn>
                        <Btn small kind="ghost" onClick={() => setEditingIdentity(null)}>Cancel</Btn>
                      </div>
                    </Modal>
                  )}
                  {otpPrompt && (
                    <Modal title="Enter OTP code" onClose={() => setOtpPrompt(null)} width={380}>
                      <p className="help" style={{ marginTop: 0 }}>
                        Password accepted. Read the real, dynamic code off this account's own email/SMS/authenticator app and
                        enter it below to finish logging in.
                      </p>
                      <Field label="OTP code">
                        <input autoFocus value={otpPrompt.otp}
                               onChange={(e) => setOtpPrompt({ ...otpPrompt, otp: e.target.value, err: null })}
                               onKeyDown={(e) => { if (e.key === "Enter") submitOtp(t); }} />
                      </Field>
                      {otpPrompt.err && <div style={{ color: colors.bad, marginTop: 6, fontSize: 12 }}>{otpPrompt.err}</div>}
                      <div style={{ marginTop: 14 }}>
                        <Btn small disabled={!otpPrompt.otp.trim()} onClick={() => submitOtp(t)}>Submit code</Btn>
                        <Btn small kind="ghost" onClick={() => setOtpPrompt(null)}>Cancel</Btn>
                      </div>
                    </Modal>
                  )}
                </div>
              )}
              {panel.kind === "idor" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Authorization / IDOR check (ACC-01, ACC-05, ACC-06).</b> Pick two test identities and, for each, the id of a
                    resource they own on this target (for example two different order numbers, or a cart id). The engine logs in as
                    each one, confirms they can access their own resource, then tries each one&apos;s id with the <b>other</b>&apos;s
                    session — the classic cross-account object check. <b>Method GET</b> checks whether it can be <b>read</b>; <b>PUT/POST/DELETE</b>
                    checks whether it can be <b>modified or deleted</b> (e.g. adding/removing items in another user&apos;s cart). Needs at
                    least two test identities (see &quot;Test identities&quot; above) and a signed authorization that allows ACTIVE and
                    authenticated testing. Use disposable test accounts only — a write probe really performs the write.
                  </p>
                  {identities.length < 2 && (
                    <p style={{ color: colors.warn, margin: "0 0 10px" }}>Add at least two test identities first.</p>
                  )}
                  {idorProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No IDOR probes yet.</p>}
                  {idorProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.method || "GET"} {pr.urlTemplate}</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        A: {identities.find((x) => x.id === pr.identityAId)?.label || pr.identityAId} (id {pr.resourceIdA}) ·
                        {" "}B: {identities.find((x) => x.id === pr.identityBId)?.label || pr.identityBId} (id {pr.resourceIdB})
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={idorBusy === pr.id} onClick={() => runIdor(t, pr.id)}>
                          {idorBusy === pr.id ? "Running…" : "Run cross-access check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeIdor(t, pr.id)}>Remove</Btn>
                      </div>
                      {idorResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {idorResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{idorResult[pr.id].error}</div>
                          ) : (
                            <>
                              {idorResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {idorResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {idorResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addIdor(e, t)} noValidate className="sep">
                    <strong>Add an IDOR probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vIdor.errors.label} hint="e.g. Order detail">
                        <input value={idorForm.label} onChange={(e) => { setIdorForm({ ...idorForm, label: e.target.value }); vIdor.clear("label"); }} />
                      </Field>
                      <Field label="URL template" required error={vIdor.errors.urlTemplate} hint={'Must contain "{id}" exactly once, on this target\'s own host'}>
                        <input value={idorForm.urlTemplate} onChange={(e) => { setIdorForm({ ...idorForm, urlTemplate: e.target.value }); vIdor.clear("urlTemplate"); }} />
                      </Field>
                      <Field label="Method" hint="GET = can read the other account's resource. PUT/POST/DELETE = can it be MODIFIED (e.g. another user's cart)?">
                        <select value={idorForm.method} onChange={(e) => setIdorForm({ ...idorForm, method: e.target.value })}>
                          <option value="GET">GET (read)</option>
                          <option value="PUT">PUT (write)</option>
                          <option value="POST">POST (write)</option>
                          <option value="DELETE">DELETE (write)</option>
                        </select>
                      </Field>
                      <Field label="Identity A" required error={vIdor.errors.identityAId}>
                        <select value={idorForm.identityAId} onChange={(e) => { setIdorForm({ ...idorForm, identityAId: e.target.value }); vIdor.clear("identityAId"); }}>
                          <option value="">Select…</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                      <Field label="A's own resource id" required error={vIdor.errors.resourceIdA} hint="e.g. 101">
                        <input value={idorForm.resourceIdA} onChange={(e) => { setIdorForm({ ...idorForm, resourceIdA: e.target.value }); vIdor.clear("resourceIdA"); }} />
                      </Field>
                      <Field label="Identity B" required error={vIdor.errors.identityBId}>
                        <select value={idorForm.identityBId} onChange={(e) => { setIdorForm({ ...idorForm, identityBId: e.target.value }); vIdor.clear("identityBId"); }}>
                          <option value="">Select…</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                      <Field label="B's own resource id" required error={vIdor.errors.resourceIdB} hint="e.g. 102, must differ from A's">
                        <input value={idorForm.resourceIdB} onChange={(e) => { setIdorForm({ ...idorForm, resourceIdB: e.target.value }); vIdor.clear("resourceIdB"); }} />
                      </Field>
                    </Grid>
                    {(idorForm.method === "PUT" || idorForm.method === "POST") && (
                      <Field label="Request body (JSON)" hint='Sent with every PUT/POST, e.g. {"quantity": 2}'>
                        <textarea rows={3} style={{ width: "100%" }} value={idorForm.bodyTemplate}
                                  onChange={(e) => setIdorForm({ ...idorForm, bodyTemplate: e.target.value })} />
                      </Field>
                    )}
                    <div style={mr}>
                      <Btn type="submit" small disabled={!idorForm.label.trim() || !idorForm.urlTemplate.trim() || !idorForm.identityAId || !idorForm.resourceIdA.trim() || !idorForm.identityBId || !idorForm.resourceIdB.trim() || ((idorForm.method === "PUT" || idorForm.method === "POST") && !idorForm.bodyTemplate.trim())}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "flow" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Guided Business Flow.</b> A tester-authored, ordered list of UI steps (click / fill / wait for
                    URL) replayed by a headless browser for one test identity at a time — login → add to cart →
                    checkout → fill address/test-card fields → place order. This is the ONE place allowed to click
                    buttons or submit a non-login form; it does ONLY the steps listed below, nothing auto-discovered.
                    Every response captured from login through the last step is scanned for a raw card number/CVV, and
                    — once two identities have each run the same recipe — for one identity&apos;s data leaking into the
                    other&apos;s session. Needs a signed authorization that allows ACTIVE and authenticated testing,
                    with active scanning switched on, and is capped at 5 runs per recipe per 24 hours.
                  </p>

                  {flowRecipes.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No recipes yet.</p>}
                  {flowRecipes.map((r) => (
                    <div key={r.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{r.label}</b> <span style={{ color: colors.muted }}>— {r.stepCount} step(s) · order id path &quot;{r.orderIdPath}&quot;</span>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" onClick={() => openFlowRuns(t, r)}>Runs</Btn>
                        <Btn small kind="ghost" onClick={() => editFlowRecipe(r)}>Edit</Btn>
                        <Btn small kind="danger" onClick={() => removeFlowRecipe(t, r.id)}>Delete</Btn>
                      </div>
                    </div>
                  ))}

                  {flowSelectedRecipe && (
                    <div className="sep">
                      <div className="row">
                        <strong>Runs — {flowSelectedRecipe.label}</strong>
                        <Btn small kind="ghost" onClick={() => refreshFlowRuns(t)}>Refresh</Btn>
                      </div>
                      <div className="row" style={{ marginTop: 6 }}>
                        <select style={{ width: 220 }} value={flowIdentityId} onChange={(e) => setFlowIdentityId(e.target.value)}>
                          <option value="">Select identity…</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                        <Btn small disabled={flowRunBusy || !flowIdentityId} onClick={() => startFlowRun(t)}>
                          {flowRunBusy ? "Starting…" : "Run"}
                        </Btn>
                        {flowCanCrossCheck() && (
                          <Btn small disabled={flowCrossCheckBusy} onClick={() => crossCheckFlow(t)}>
                            {flowCrossCheckBusy ? "Cross-checking…" : "Cross-check IDOR"}
                          </Btn>
                        )}
                      </div>
                      {identities.length < 2 && (
                        <p style={{ color: colors.warn, margin: "6px 0 0" }}>
                          Add at least two test identities (see &quot;Test identities&quot; above) to run this flow for both and cross-check IDOR.
                        </p>
                      )}
                      {flowRuns.length === 0 && <p style={{ color: colors.muted, margin: "6px 0" }}>No runs yet.</p>}
                      {flowRuns.length > 0 && (
                        <table style={{ marginTop: 6, width: "100%", fontSize: 12 }}>
                          <thead><tr><th style={{ textAlign: "left" }}>Identity</th><th style={{ textAlign: "left" }}>Status</th>
                            <th style={{ textAlign: "left" }}>Progress</th><th style={{ textAlign: "left" }}>Order id</th></tr></thead>
                          <tbody>
                            {flowRuns.map((r) => (
                              <tr key={r.id}>
                                <td>{identities.find((i) => i.id === r.identityId)?.label || r.identityId}</td>
                                <td><Badge text={r.status} /></td>
                                <td>
                                  {r.status === "RUNNING" || r.status === "QUEUED"
                                    ? `Step ${r.currentStepIndex}/${r.totalSteps}${r.currentStepDescription ? ": " + r.currentStepDescription : ""}`
                                    : r.status === "FAILED" ? (r.errorSummary || "Failed") : `${r.totalSteps} step(s)`}
                                </td>
                                <td>{r.extractedOrderId || "—"}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                      {(() => {
                        const liveRun = flowRuns.find((r) => r.status === "RUNNING") || flowRuns.find((r) => r.status === "QUEUED");
                        return liveRun ? <LiveFrame kind="flow" id={liveRun.id} active /> : null;
                      })()}
                      {flowCrossCheckResult && (
                        <div style={{ marginTop: 10, fontSize: 12 }}>
                          {flowCrossCheckResult.error ? (
                            <div style={{ color: colors.bad }}>{flowCrossCheckResult.error}</div>
                          ) : (
                            <>
                              {flowCrossCheckResult.runResult?.vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {flowCrossCheckResult.runResult.vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {flowCrossCheckResult.runResult?.checks?.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  <form onSubmit={(e) => saveFlowRecipe(e, t)} noValidate className="sep">
                    <strong>{flowEditingId ? "Edit recipe" : "Add a recipe"}</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vFlow.errors.label} hint="e.g. Place order">
                        <input value={flowRecipeForm.label} onChange={(e) => { setFlowRecipeForm({ ...flowRecipeForm, label: e.target.value }); vFlow.clear("label"); }} />
                      </Field>
                      <Field label="Order id path" hint='Dot-path into the final response JSON, e.g. "id" or "data.order.id"'>
                        <input value={flowRecipeForm.orderIdPath} onChange={(e) => setFlowRecipeForm({ ...flowRecipeForm, orderIdPath: e.target.value })} />
                      </Field>
                    </Grid>
                    <div style={{ marginTop: 10 }}>
                      <b>Steps (replayed in this order)</b>
                      {flowStepsForm.map((s, i) => (
                        <div key={i} className="row" style={{ marginTop: 6, alignItems: "flex-start" }}>
                          <span style={{ color: colors.muted, minWidth: 18 }}>{i + 1}.</span>
                          <select value={s.action} onChange={(e) => updateFlowStepRow(i, { action: e.target.value })}>
                            <option value="click">click</option>
                            <option value="fill">fill</option>
                            <option value="waitForURL">waitForURL</option>
                          </select>
                          {(s.action === "click" || s.action === "fill") && (
                            <input placeholder="selector, e.g. text=Add to Cart" style={{ width: 220 }}
                                   value={s.selector} onChange={(e) => updateFlowStepRow(i, { selector: e.target.value })} />
                          )}
                          {s.action === "fill" && (
                            <input placeholder="value" style={{ width: 160 }}
                                   value={s.value} onChange={(e) => updateFlowStepRow(i, { value: e.target.value })} />
                          )}
                          {s.action === "waitForURL" && (
                            <input placeholder="pattern, e.g. **/order-confirmation**" style={{ width: 240 }}
                                   value={s.pattern} onChange={(e) => updateFlowStepRow(i, { pattern: e.target.value })} />
                          )}
                          <Btn small kind="ghost" onClick={() => removeFlowStepRow(i)} disabled={flowStepsForm.length <= 1}>Remove</Btn>
                        </div>
                      ))}
                      <div style={{ marginTop: 6 }}>
                        <Btn small kind="ghost" onClick={addFlowStepRow}>Add step</Btn>
                      </div>
                    </div>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!flowRecipeForm.label.trim()
                        || flowStepsForm.some((s) => (s.action === "click" || s.action === "fill") && !s.selector?.trim())
                        || flowStepsForm.some((s) => s.action === "waitForURL" && !s.pattern?.trim())}>
                        {flowEditingId ? "Save changes" : "Save recipe"}
                      </Btn>
                      {flowEditingId && <Btn small kind="ghost" onClick={cancelEditFlowRecipe}>Cancel edit</Btn>}
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "idenum" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Sequential/incremental id enumeration (ACC-07).</b> Pick ONE test identity — no manual resource id
                    needed. The engine logs in, reads that identity&apos;s <b>own</b> id straight out of the login response
                    at the dot-path you give (e.g. a customer id or user id that was leaking in the response), then
                    tries nearby ids (own id &plusmn; 1..range) with the <b>same</b> session to see whether another
                    customer&apos;s data comes back. Needs at least one test identity (see &quot;Test identities&quot; above)
                    and a signed authorization that allows ACTIVE and authenticated testing.
                  </p>
                  {identities.length === 0 && (
                    <p style={{ color: colors.warn, margin: "0 0 10px" }}>Add a test identity first.</p>
                  )}
                  {idEnumProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No id enumeration probes yet.</p>}
                  {idEnumProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.urlTemplate}</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        {identities.find((x) => x.id === pr.identityId)?.label || pr.identityId} · id path &quot;{pr.idPath}&quot; · range &plusmn;{pr.idRange}
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={idEnumBusy === pr.id} onClick={() => runIdEnum(t, pr.id)}>
                          {idEnumBusy === pr.id ? "Running…" : "Run sequential id check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeIdEnum(t, pr.id)}>Remove</Btn>
                      </div>
                      {idEnumResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {idEnumResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{idEnumResult[pr.id].error}</div>
                          ) : (
                            <>
                              {idEnumResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {idEnumResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {idEnumResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addIdEnum(e, t)} noValidate className="sep">
                    <strong>Add an id enumeration probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vIdEnum.errors.label} hint="e.g. Customer detail">
                        <input value={idEnumForm.label} onChange={(e) => { setIdEnumForm({ ...idEnumForm, label: e.target.value }); vIdEnum.clear("label"); }} />
                      </Field>
                      <Field label="URL template" required error={vIdEnum.errors.urlTemplate} hint={'Must contain "{id}" exactly once, on this target\'s own host'}>
                        <input value={idEnumForm.urlTemplate} onChange={(e) => { setIdEnumForm({ ...idEnumForm, urlTemplate: e.target.value }); vIdEnum.clear("urlTemplate"); }} />
                      </Field>
                      <Field label="Identity" required error={vIdEnum.errors.identityId}>
                        <select value={idEnumForm.identityId} onChange={(e) => { setIdEnumForm({ ...idEnumForm, identityId: e.target.value }); vIdEnum.clear("identityId"); }}>
                          <option value="">Select…</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                      <Field label="Id path" required error={vIdEnum.errors.idPath} hint={'Dot-path to this identity’s OWN id in the login response, e.g. "data.customer.id"'}>
                        <input value={idEnumForm.idPath} onChange={(e) => { setIdEnumForm({ ...idEnumForm, idPath: e.target.value }); vIdEnum.clear("idPath"); }} />
                      </Field>
                      <Field label="Range" hint="How far above/below the own id to try (1-10)">
                        <input type="number" min={1} max={10} value={idEnumForm.idRange}
                               onChange={(e) => setIdEnumForm({ ...idEnumForm, idRange: Number(e.target.value) })} />
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!idEnumForm.label.trim() || !idEnumForm.urlTemplate.trim() || !idEnumForm.identityId || !idEnumForm.idPath.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "privesc" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Vertical privilege escalation / HTTP method tampering (ACC-02, ACC-08).</b> Pick a
                    lower-privileged test identity and a method+URL you believe <b>should</b> be denied to it
                    (e.g. an admin-only page or action). The engine sends that identity&apos;s session there; if
                    it is correctly denied, it also tries a few other HTTP verbs on the same URL to catch
                    authorization enforced on one verb but not another. Needs a signed authorization that
                    allows ACTIVE and authenticated testing.
                  </p>
                  {identities.length === 0 && (
                    <p style={{ color: colors.warn, margin: "0 0 10px" }}>Add a test identity first.</p>
                  )}
                  {privEscProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No privilege escalation probes yet.</p>}
                  {privEscProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.method} {pr.url}</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        {identities.find((x) => x.id === pr.identityId)?.label || pr.identityId}
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={privEscBusy === pr.id} onClick={() => runPrivEsc(t, pr.id)}>
                          {privEscBusy === pr.id ? "Running…" : "Run privilege escalation check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removePrivEsc(t, pr.id)}>Remove</Btn>
                      </div>
                      {privEscResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {privEscResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{privEscResult[pr.id].error}</div>
                          ) : (
                            <>
                              {privEscResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {privEscResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {privEscResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addPrivEsc(e, t)} noValidate className="sep">
                    <strong>Add a privilege escalation probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vPrivEsc.errors.label} hint="e.g. Admin user list">
                        <input value={privEscForm.label} onChange={(e) => { setPrivEscForm({ ...privEscForm, label: e.target.value }); vPrivEsc.clear("label"); }} />
                      </Field>
                      <Field label="Identity" required error={vPrivEsc.errors.identityId}>
                        <select value={privEscForm.identityId} onChange={(e) => { setPrivEscForm({ ...privEscForm, identityId: e.target.value }); vPrivEsc.clear("identityId"); }}>
                          <option value="">Select…</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                      <Field label="Method" required error={vPrivEsc.errors.method} hint="The method you expect to be DENIED">
                        <select value={privEscForm.method} onChange={(e) => setPrivEscForm({ ...privEscForm, method: e.target.value })}>
                          {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => <option key={m}>{m}</option>)}
                        </select>
                      </Field>
                      <Field label="URL" required error={vPrivEsc.errors.url} hint="On this target's own host">
                        <input value={privEscForm.url} onChange={(e) => { setPrivEscForm({ ...privEscForm, url: e.target.value }); vPrivEsc.clear("url"); }} />
                      </Field>
                      <Field label="Body template" hint="JSON body for non-GET methods (optional)">
                        <input value={privEscForm.bodyTemplate} onChange={(e) => setPrivEscForm({ ...privEscForm, bodyTemplate: e.target.value })} />
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!privEscForm.label.trim() || !privEscForm.identityId || !privEscForm.url.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "registration" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Registration/account abuse (REG-01 duplicate email, REG-02 response leak, REG-03 mass
                    assignment).</b> No test identity needed — each run registers its own throwaway account(s)
                    against the registration endpoint you configure. The body template must contain the literal
                    placeholder <code>{"{{email}}"}</code> exactly once; a fresh unique email is substituted in
                    on every run. This creates real accounts on the target — expect to see (and can clean up)
                    probe accounts afterwards.
                  </p>
                  {registrationProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No registration probes yet.</p>}
                  {registrationProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.method} {pr.registerUrl}</span>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={registrationBusy === pr.id} onClick={() => runRegistration(t, pr.id)}>
                          {registrationBusy === pr.id ? "Running…" : "Run registration abuse check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeRegistration(t, pr.id)}>Remove</Btn>
                      </div>
                      {registrationResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {registrationResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{registrationResult[pr.id].error}</div>
                          ) : (
                            <>
                              {registrationResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {registrationResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {registrationResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addRegistration(e, t)} noValidate className="sep">
                    <strong>Add a registration probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vRegistration.errors.label} hint="e.g. Customer signup">
                        <input value={registrationForm.label} onChange={(e) => { setRegistrationForm({ ...registrationForm, label: e.target.value }); vRegistration.clear("label"); }} />
                      </Field>
                      <Field label="Registration URL" required error={vRegistration.errors.registerUrl} hint="On this target's own host">
                        <input value={registrationForm.registerUrl} onChange={(e) => { setRegistrationForm({ ...registrationForm, registerUrl: e.target.value }); vRegistration.clear("registerUrl"); }} />
                      </Field>
                      <Field label="Method">
                        <select value={registrationForm.method} onChange={(e) => setRegistrationForm({ ...registrationForm, method: e.target.value })}>
                          {["POST", "PUT"].map((m) => <option key={m}>{m}</option>)}
                        </select>
                      </Field>
                      <Field label="Body template" required error={vRegistration.errors.bodyTemplate} hint='JSON; must contain "{{email}}" exactly once'>
                        <input value={registrationForm.bodyTemplate} onChange={(e) => { setRegistrationForm({ ...registrationForm, bodyTemplate: e.target.value }); vRegistration.clear("bodyTemplate"); }} />
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!registrationForm.label.trim() || !registrationForm.registerUrl.trim() || !registrationForm.bodyTemplate.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "authbypass" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>No-session forced-browsing admin access (ACC-09).</b> Modelled on a real pentest finding
                    where an internal auth-check endpoint logged an attacker in with no credentials at all. Pick
                    a method+URL you believe <b>should</b> require login (e.g. an admin page or internal
                    auth-check route). The engine calls it with NO Authorization header and NO session cookie;
                    a 2xx response with a real body means it is reachable by anyone, with no login at all.
                  </p>
                  {authBypassProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No auth bypass probes yet.</p>}
                  {authBypassProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.method} {pr.url}</span>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={authBypassBusy === pr.id} onClick={() => runAuthBypass(t, pr.id)}>
                          {authBypassBusy === pr.id ? "Running…" : "Run auth bypass check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeAuthBypass(t, pr.id)}>Remove</Btn>
                      </div>
                      {authBypassResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {authBypassResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{authBypassResult[pr.id].error}</div>
                          ) : (
                            <>
                              {authBypassResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {authBypassResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {authBypassResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addAuthBypass(e, t)} noValidate className="sep">
                    <strong>Add an auth bypass probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vAuthBypass.errors.label} hint="e.g. Admin panel (no session)">
                        <input value={authBypassForm.label} onChange={(e) => { setAuthBypassForm({ ...authBypassForm, label: e.target.value }); vAuthBypass.clear("label"); }} />
                      </Field>
                      <Field label="Method" required error={vAuthBypass.errors.method}>
                        <select value={authBypassForm.method} onChange={(e) => setAuthBypassForm({ ...authBypassForm, method: e.target.value })}>
                          {["GET", "POST", "PUT", "DELETE"].map((m) => <option key={m}>{m}</option>)}
                        </select>
                      </Field>
                      <Field label="URL" required error={vAuthBypass.errors.url} hint="On this target's own host">
                        <input value={authBypassForm.url} onChange={(e) => { setAuthBypassForm({ ...authBypassForm, url: e.target.value }); vAuthBypass.clear("url"); }} />
                      </Field>
                      <Field label="Body template" hint="JSON body for non-GET methods (optional)">
                        <input value={authBypassForm.bodyTemplate} onChange={(e) => setAuthBypassForm({ ...authBypassForm, bodyTemplate: e.target.value })} />
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!authBypassForm.label.trim() || !authBypassForm.url.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "errdisclosure" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Verbose error / stack-trace disclosure (ERR-01) + parameter-count auth-bypass pattern
                    (ERR-02).</b> Calls the URL as configured, then with mangled path segments, looking for a
                    leaked stack trace or internal error page. If the leaked error names an exact argument
                    count mismatch (as in a real pentest finding where a PHP "ArgumentCountError" revealed the
                    missing parameter), it retries with the missing segment(s) added and flags it for manual
                    review if that changes the response to something error-free — this matches a known
                    authentication-bypass pattern and needs a human to confirm what access it actually grants.
                  </p>
                  {errorDisclosureProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No error disclosure probes yet.</p>}
                  {errorDisclosureProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.method} {pr.url}</span>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={errorDisclosureBusy === pr.id} onClick={() => runErrorDisclosure(t, pr.id)}>
                          {errorDisclosureBusy === pr.id ? "Running…" : "Run error disclosure check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeErrorDisclosure(t, pr.id)}>Remove</Btn>
                      </div>
                      {errorDisclosureResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {errorDisclosureResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{errorDisclosureResult[pr.id].error}</div>
                          ) : (
                            <>
                              {errorDisclosureResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {errorDisclosureResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {errorDisclosureResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addErrorDisclosure(e, t)} noValidate className="sep">
                    <strong>Add an error disclosure probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vErrorDisclosure.errors.label} hint="e.g. Internal auth check">
                        <input value={errorDisclosureForm.label} onChange={(e) => { setErrorDisclosureForm({ ...errorDisclosureForm, label: e.target.value }); vErrorDisclosure.clear("label"); }} />
                      </Field>
                      <Field label="Method" required error={vErrorDisclosure.errors.method}>
                        <select value={errorDisclosureForm.method} onChange={(e) => setErrorDisclosureForm({ ...errorDisclosureForm, method: e.target.value })}>
                          {["GET", "POST", "PUT", "DELETE"].map((m) => <option key={m}>{m}</option>)}
                        </select>
                      </Field>
                      <Field label="URL" required error={vErrorDisclosure.errors.url} hint="On this target's own host">
                        <input value={errorDisclosureForm.url} onChange={(e) => { setErrorDisclosureForm({ ...errorDisclosureForm, url: e.target.value }); vErrorDisclosure.clear("url"); }} />
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!errorDisclosureForm.label.trim() || !errorDisclosureForm.url.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "upload" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>File upload / extension bypass (FILE-06).</b> Uploads a small, harmless marker file under a
                    dangerous extension (e.g. <code>.php</code>) and a double extension (e.g. <code>.jpg.php</code>), then
                    tries to fetch it back at the retrieval URL. It only reports a problem when the exact bytes it sent
                    come back — never from the upload call alone returning success.
                  </p>
                  {uploadProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No upload probes yet.</p>}
                  {uploadProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.uploadUrl} (field &quot;{pr.fieldName}&quot;)</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        Retrieval: {pr.retrievalUrlTemplate} ·
                        {" "}{pr.identityId ? `as ${identities.find((x) => x.id === pr.identityId)?.label || pr.identityId}` : "anonymous"}
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={uploadBusy === pr.id} onClick={() => runUpload(t, pr.id)}>
                          {uploadBusy === pr.id ? "Running…" : "Run upload check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeUpload(t, pr.id)}>Remove</Btn>
                      </div>
                      {uploadResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {uploadResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{uploadResult[pr.id].error}</div>
                          ) : (
                            <>
                              {uploadResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {uploadResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {uploadResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addUpload(e, t)} noValidate className="sep">
                    <strong>Add an upload probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vUpload.errors.label} hint="e.g. Avatar upload">
                        <input value={uploadForm.label} onChange={(e) => { setUploadForm({ ...uploadForm, label: e.target.value }); vUpload.clear("label"); }} />
                      </Field>
                      <Field label="Upload URL" required error={vUpload.errors.uploadUrl}>
                        <input value={uploadForm.uploadUrl} onChange={(e) => { setUploadForm({ ...uploadForm, uploadUrl: e.target.value }); vUpload.clear("uploadUrl"); }} />
                      </Field>
                      <Field label="Form field name" hint='The multipart field the API expects, e.g. "file"'>
                        <input value={uploadForm.fieldName} onChange={(e) => setUploadForm({ ...uploadForm, fieldName: e.target.value })} />
                      </Field>
                      <Field label="Retrieval URL template" required error={vUpload.errors.retrievalUrlTemplate} hint={'Must contain "{filename}" exactly once'}>
                        <input value={uploadForm.retrievalUrlTemplate} onChange={(e) => { setUploadForm({ ...uploadForm, retrievalUrlTemplate: e.target.value }); vUpload.clear("retrievalUrlTemplate"); }} />
                      </Field>
                      <Field label="Upload as" hint="Optional: a test identity's session, or leave blank for an anonymous upload">
                        <select value={uploadForm.identityId} onChange={(e) => setUploadForm({ ...uploadForm, identityId: e.target.value })}>
                          <option value="">Anonymous</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                    </Grid>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!uploadForm.label.trim() || !uploadForm.uploadUrl.trim() || !uploadForm.retrievalUrlTemplate.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "business" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Checkout / business logic (generalizes ECOM-02/03/04/05/09, BUS-03/07).</b> One request is replayed
                    three ways: as-is, with one field tampered (e.g. price set to 0.01), and several times at once. Each
                    needs its own working &quot;baseline&quot; call right before it to count as evidence — never a single odd
                    response. Because these are real actions (an order, a coupon), one check can use up shared state
                    (stock, a single coupon) that the next one needs — run probes one at a time against a resettable
                    test account when that matters.
                  </p>
                  {businessProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No business logic probes yet.</p>}
                  {businessProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.httpMethod} {pr.requestUrl}</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        {pr.tamperedField ? `Tamper: ${pr.tamperedField} → ${pr.tamperedValue} · ` : ""}
                        Concurrency: {pr.concurrency} ·
                        {" "}{pr.identityId ? `as ${identities.find((x) => x.id === pr.identityId)?.label || pr.identityId}` : "anonymous"}
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={businessBusy === pr.id} onClick={() => runBusiness(t, pr.id)}>
                          {businessBusy === pr.id ? "Running…" : "Run business logic check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeBusiness(t, pr.id)}>Remove</Btn>
                      </div>
                      {businessResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {businessResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{businessResult[pr.id].error}</div>
                          ) : (
                            <>
                              {businessResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {businessResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {businessResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addBusiness(e, t)} noValidate className="sep">
                    <strong>Add a business logic probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vBusiness.errors.label} hint="e.g. Checkout">
                        <input value={businessForm.label} onChange={(e) => { setBusinessForm({ ...businessForm, label: e.target.value }); vBusiness.clear("label"); }} />
                      </Field>
                      <Field label="Request URL" required error={vBusiness.errors.requestUrl}>
                        <input value={businessForm.requestUrl} onChange={(e) => { setBusinessForm({ ...businessForm, requestUrl: e.target.value }); vBusiness.clear("requestUrl"); }} />
                      </Field>
                      <Field label="Method">
                        <select value={businessForm.httpMethod} onChange={(e) => setBusinessForm({ ...businessForm, httpMethod: e.target.value })}>
                          <option value="POST">POST</option>
                          <option value="PUT">PUT</option>
                        </select>
                      </Field>
                      <Field label="Concurrency" hint="2-10 parallel requests for the race check">
                        <input type="number" min={2} max={10} value={businessForm.concurrency}
                               onChange={(e) => setBusinessForm({ ...businessForm, concurrency: Number(e.target.value) })} />
                      </Field>
                      <Field label="Tampered field" hint="Optional: a top-level key in the body below, e.g. price">
                        <input value={businessForm.tamperedField} onChange={(e) => setBusinessForm({ ...businessForm, tamperedField: e.target.value })} />
                      </Field>
                      <Field label="Tampered value" hint='JSON value, e.g. 0.01, -5, true, or "CODE"'>
                        <input value={businessForm.tamperedValue} onChange={(e) => setBusinessForm({ ...businessForm, tamperedValue: e.target.value })} />
                      </Field>
                      <Field label="Send as" hint="Optional: a test identity's session, or leave blank for an anonymous request">
                        <select value={businessForm.identityId} onChange={(e) => setBusinessForm({ ...businessForm, identityId: e.target.value })}>
                          <option value="">Anonymous</option>
                          {identities.map((i) => <option key={i.id} value={i.id}>{i.label}</option>)}
                        </select>
                      </Field>
                    </Grid>
                    <div style={{ marginTop: 10 }}>
                      <Field label="Body template" required error={vBusiness.errors.bodyTemplate} hint="A valid JSON object; the tampered field must be one of its top-level keys">
                        <textarea rows={5} style={{ fontFamily: "monospace", fontSize: 12.5 }} value={businessForm.bodyTemplate}
                                  onChange={(e) => { setBusinessForm({ ...businessForm, bodyTemplate: e.target.value }); vBusiness.clear("bodyTemplate"); }} />
                      </Field>
                    </div>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!businessForm.label.trim() || !businessForm.requestUrl.trim() || !businessForm.bodyTemplate.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "webattack" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Web attack probes (WATK-01..08).</b> One probe shape, eight check types. CORS and
                    Clickjacking only need the URL. Open redirect needs a query parameter + the external
                    redirect target in &quot;Probe value&quot;. Forwarded-host trust only needs the URL. SSTI and
                    CRLF injection need a field name (+ Query/Body) to inject into — Body also needs a JSON
                    body template. SSRF needs a field (+ Query/Body, + body template if Body) and a callout
                    URL in &quot;Probe value&quot; you control and can check for an inbound hit — it is never
                    auto-confirmed, only flagged for manual review. Token binding needs the header name in
                    &quot;Field&quot; and the captured token value in &quot;Probe value&quot;.
                  </p>
                  {webAttackProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No web attack probes yet.</p>}
                  {webAttackProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— {pr.checkType} · {pr.httpMethod} {pr.url}</span>
                      {(pr.targetField || pr.probeValue) && (
                        <div style={{ color: colors.muted, fontSize: 12 }}>
                          {pr.targetField ? `Field: ${pr.targetField} (${pr.targetLocation || "QUERY"}) · ` : ""}
                          {pr.probeValue ? `Probe value: ${pr.probeValue}` : ""}
                        </div>
                      )}
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={webAttackBusy === pr.id} onClick={() => runWebAttack(t, pr.id)}>
                          {webAttackBusy === pr.id ? "Running…" : "Run check"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeWebAttack(t, pr.id)}>Remove</Btn>
                      </div>
                      {webAttackResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {webAttackResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{webAttackResult[pr.id].error}</div>
                          ) : (
                            <>
                              {webAttackResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {webAttackResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {webAttackResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addWebAttack(e, t)} noValidate className="sep">
                    <strong>Add a web attack probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vWebAttack.errors.label} hint="e.g. Checkout CORS">
                        <input value={webAttackForm.label} onChange={(e) => { setWebAttackForm({ ...webAttackForm, label: e.target.value }); vWebAttack.clear("label"); }} />
                      </Field>
                      <Field label="Check type">
                        <select value={webAttackForm.checkType} onChange={(e) => setWebAttackForm({ ...webAttackForm, checkType: e.target.value })}>
                          <option value="CORS">CORS</option>
                          <option value="CLICKJACKING">Clickjacking</option>
                          <option value="OPEN_REDIRECT">Open redirect</option>
                          <option value="FORWARDED_HOST">Forwarded-host trust</option>
                          <option value="SSTI">Server-side template injection</option>
                          <option value="CRLF">CRLF / header injection</option>
                          <option value="SSRF">SSRF</option>
                          <option value="TOKEN_BINDING">Token binding</option>
                        </select>
                      </Field>
                      <Field label="URL" required error={vWebAttack.errors.url}>
                        <input value={webAttackForm.url} onChange={(e) => { setWebAttackForm({ ...webAttackForm, url: e.target.value }); vWebAttack.clear("url"); }} />
                      </Field>
                      <Field label="Method">
                        <select value={webAttackForm.httpMethod} onChange={(e) => setWebAttackForm({ ...webAttackForm, httpMethod: e.target.value })}>
                          <option value="GET">GET</option>
                          <option value="POST">POST</option>
                          <option value="PUT">PUT</option>
                          <option value="DELETE">DELETE</option>
                        </select>
                      </Field>
                      <Field label="Field" hint="Query param / JSON field / header name, depending on check type">
                        <input value={webAttackForm.targetField} onChange={(e) => setWebAttackForm({ ...webAttackForm, targetField: e.target.value })} />
                      </Field>
                      <Field label="Field location">
                        <select value={webAttackForm.targetLocation} onChange={(e) => setWebAttackForm({ ...webAttackForm, targetLocation: e.target.value })}>
                          <option value="QUERY">Query parameter</option>
                          <option value="BODY">JSON body field</option>
                        </select>
                      </Field>
                      <Field label="Probe value" hint="Redirect target / callout URL / token value, depending on check type">
                        <input value={webAttackForm.probeValue} onChange={(e) => setWebAttackForm({ ...webAttackForm, probeValue: e.target.value })} />
                      </Field>
                    </Grid>
                    <div style={{ marginTop: 10 }}>
                      <Field label="Body template" hint="Optional: a valid JSON object, used when Field location is Body">
                        <textarea rows={4} style={{ fontFamily: "monospace", fontSize: 12.5 }} value={webAttackForm.bodyTemplate}
                                  onChange={(e) => setWebAttackForm({ ...webAttackForm, bodyTemplate: e.target.value })} />
                      </Field>
                    </div>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!webAttackForm.label.trim() || !webAttackForm.url.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "otp" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>OTP / email-verification probe.</b> OTP-01 checks whether the &quot;send OTP&quot; response leaks
                    the code itself. OTP-02 tries one obviously wrong code against &quot;verify OTP&quot;. OTP-03 (reuse)
                    and OTP-04 (expiry) only run when OTP-01 manages to capture a real code from that response —
                    there is no guessing and no third-party inbox involved, by design. The verify-OTP body must
                    contain the literal placeholder <code>{"{{OTP}}"}</code> where the code goes.
                  </p>
                  {otpProbesList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No OTP probes yet.</p>}
                  {otpProbesList.map((pr) => (
                    <div key={pr.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{pr.label}</b> <span style={{ color: colors.muted }}>— verify: {pr.verifyOtpMethod} {pr.verifyOtpUrl}</span>
                      <div style={{ color: colors.muted, fontSize: 12 }}>
                        {pr.sendOtpUrl ? `send: ${pr.sendOtpMethod} ${pr.sendOtpUrl} · ` : "no send-OTP endpoint configured · "}
                        {pr.expiryWaitSeconds > 0 ? `expiry wait: ${pr.expiryWaitSeconds}s` : "expiry check skipped"}
                      </div>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={otpBusy === pr.id} onClick={() => runOtp(t, pr.id)}>
                          {otpBusy === pr.id ? "Running…" : "Run OTP checks"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeOtp(t, pr.id)}>Remove</Btn>
                      </div>
                      {otpResult[pr.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {otpResult[pr.id].error ? (
                            <div style={{ color: colors.bad }}>{otpResult[pr.id].error}</div>
                          ) : (
                            <>
                              {otpResult[pr.id].vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {otpResult[pr.id].vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {otpResult[pr.id].checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addOtp(e, t)} noValidate className="sep">
                    <strong>Add an OTP probe</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vOtp.errors.label} hint="e.g. Login OTP">
                        <input value={otpForm.label} onChange={(e) => { setOtpForm({ ...otpForm, label: e.target.value }); vOtp.clear("label"); }} />
                      </Field>
                      <Field label="Send-OTP URL" hint="Optional, but needed for OTP-01/03/04 to capture a real code">
                        <input value={otpForm.sendOtpUrl} onChange={(e) => setOtpForm({ ...otpForm, sendOtpUrl: e.target.value })} />
                      </Field>
                      <Field label="Send-OTP method">
                        <select value={otpForm.sendOtpMethod} onChange={(e) => setOtpForm({ ...otpForm, sendOtpMethod: e.target.value })}>
                          <option value="POST">POST</option>
                          <option value="PUT">PUT</option>
                          <option value="GET">GET</option>
                        </select>
                      </Field>
                      <Field label="Verify-OTP URL" required error={vOtp.errors.verifyOtpUrl}>
                        <input value={otpForm.verifyOtpUrl} onChange={(e) => { setOtpForm({ ...otpForm, verifyOtpUrl: e.target.value }); vOtp.clear("verifyOtpUrl"); }} />
                      </Field>
                      <Field label="Verify-OTP method">
                        <select value={otpForm.verifyOtpMethod} onChange={(e) => setOtpForm({ ...otpForm, verifyOtpMethod: e.target.value })}>
                          <option value="POST">POST</option>
                          <option value="PUT">PUT</option>
                          <option value="GET">GET</option>
                        </select>
                      </Field>
                      <Field label="Expiry wait (seconds)" hint="0 = skip OTP-04. Kept short (max 90s) to stay inside one request.">
                        <input type="number" min={0} max={90} value={otpForm.expiryWaitSeconds}
                               onChange={(e) => setOtpForm({ ...otpForm, expiryWaitSeconds: Number(e.target.value) })} />
                      </Field>
                    </Grid>
                    <div style={{ marginTop: 10 }}>
                      <Field label="Send-OTP body template" hint="A valid JSON object (ignored if no Send-OTP URL is set)">
                        <textarea rows={3} style={{ fontFamily: "monospace", fontSize: 12.5 }} value={otpForm.sendOtpBodyTemplate}
                                  onChange={(e) => setOtpForm({ ...otpForm, sendOtpBodyTemplate: e.target.value })} />
                      </Field>
                    </div>
                    <div style={{ marginTop: 10 }}>
                      <Field label="Verify-OTP body template" required error={vOtp.errors.verifyOtpBodyTemplate}
                             hint={'Must contain the placeholder {{OTP}} where the code goes'}>
                        <textarea rows={3} style={{ fontFamily: "monospace", fontSize: 12.5 }} value={otpForm.verifyOtpBodyTemplate}
                                  onChange={(e) => { setOtpForm({ ...otpForm, verifyOtpBodyTemplate: e.target.value }); vOtp.clear("verifyOtpBodyTemplate"); }} />
                      </Field>
                    </div>
                    <div style={mr}>
                      <Btn type="submit" small disabled={!otpForm.label.trim() || !otpForm.verifyOtpUrl.trim() || !otpForm.verifyOtpBodyTemplate.trim()}>Save probe</Btn>
                    </div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "deps" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">
                    <b>Dependency scan (L: npm audit).</b> Upload a <code>package-lock.json</code> and it is checked against
                    npm&apos;s own advisory database. This never touches the target&apos;s live systems — only the public npm
                    registry — so it needs a signed authorization covering this target, but not ACTIVE or authenticated testing.
                  </p>
                  {depsList.length === 0 && <p style={{ color: colors.muted, margin: "0 0 10px" }}>No manifests uploaded yet.</p>}
                  {depsList.map((m) => (
                    <div key={m.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "8px 0" }}>
                      <b>{m.label}</b> <span style={{ color: colors.muted }}>— {m.ecosystem} · {m.contentLength.toLocaleString()} characters</span>
                      <div style={{ marginTop: 4 }}>
                        <Btn small kind="ghost" disabled={depsBusy === m.id} onClick={() => runDeps(t, m.id)}>
                          {depsBusy === m.id ? "Scanning…" : "Run dependency scan"}
                        </Btn>
                        <Btn small kind="ghost" onClick={() => removeDeps(t, m.id)}>Remove</Btn>
                      </div>
                      {depsResult[m.id] && (
                        <div style={{ marginTop: 6, fontSize: 12 }}>
                          {depsResult[m.id].error ? (
                            <div style={{ color: colors.bad }}>{depsResult[m.id].error}</div>
                          ) : depsResult[m.id].checks.length === 0 ? (
                            <div style={{ color: colors.ok }}>No known vulnerabilities reported by npm.</div>
                          ) : (
                            <>
                              <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                {depsResult[m.id].vulnerableCount} finding(s) added below.
                              </div>
                              {depsResult[m.id].checks.map((c: any, i: number) => (
                                <div key={i} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{ color: colors.bad, fontWeight: 600, minWidth: 70 }}>{c.severity}</span>
                                  <span>{c.title}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                  <form onSubmit={(e) => addDeps(e, t)} noValidate className="sep">
                    <strong>Upload a package-lock.json</strong>
                    <div style={{ height: 10 }} />
                    <Grid min={200}>
                      <Field label="Label" required error={vDeps.errors.label} hint="e.g. Backend lockfile">
                        <input value={depsForm.label} onChange={(e) => { setDepsForm({ ...depsForm, label: e.target.value }); vDeps.clear("label"); }} />
                      </Field>
                      <Field label="File">
                        <input type="file" accept=".json,application/json" onChange={onDepsFile} />
                      </Field>
                    </Grid>
                    {vDeps.errors.manifestContent && <div className="field-error" role="alert" style={{ marginTop: 6 }}>{vDeps.errors.manifestContent}</div>}
                    <div style={mr}><Btn type="submit" small disabled={!depsForm.label.trim() || !depsForm.manifestContent.trim()}>Upload</Btn></div>
                  </form>
                  <div style={mr}><Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn></div>
                </div>
              )}
              {panel.kind === "gate" && (
                <div style={{ marginTop: 10, fontSize: 13 }}>
                  <p className="help">Dry run: asks the authorization gate exactly what a real scan would ask. Nothing is scanned.</p>
                  <div className="row">
                    <select style={{ width: 140 }} value={gate.category} onChange={(e) => {
                      const category = e.target.value;
                      setGate({ ...gate, category, mode: MODE_MATTERS(category) ? gate.mode : "PASSIVE" });
                    }}>
                      {METHODS.map((m) => <option key={m}>{m}</option>)}
                    </select>
                    {MODE_MATTERS(gate.category) && (
                      <select style={{ width: 140 }} value={gate.mode} onChange={(e) => setGate({ ...gate, mode: e.target.value })}>
                        <option>PASSIVE</option><option>ACTIVE</option>
                      </select>
                    )}
                    <span>
                      <Btn small onClick={() => doGate(t)}>Check gate</Btn>
                      <Btn small kind="ghost" onClick={() => { setPanel(null); setNotes({}); }}>Close</Btn>
                    </span>
                  </div>
                  {gateResult && (
                    <p style={{ color: gateResult.allowed ? colors.ok : colors.bad, fontWeight: 600 }}>
                      {gateResult.allowed
                        ? `ALLOWED (${gateResult.effectiveMode}). Resolved: ${gateResult.resolvedAddresses.join(", ")}`
                        : `DENIED: ${gateResult.reason}`}
                    </p>
                  )}
                  {t.kind === "DOMAIN" && (
                    <div className="sep">
                      <p className="help" style={{ marginTop: 0 }}>
                        <b>DNS hygiene (NET-09).</b> Checks SPF and DMARC records for email-spoofing protection. Pure DNS
                        reads — nothing is sent to the target&apos;s application, so this needs only a signed authorization
                        covering NETWORK, not ACTIVE or authenticated testing.
                      </p>
                      <Btn small disabled={dnsBusy} onClick={() => runDns(t)}>{dnsBusy ? "Checking…" : "Run DNS hygiene check"}</Btn>
                      {dnsResult && (
                        <div style={{ marginTop: 8, fontSize: 12 }}>
                          {dnsResult.error ? (
                            <div style={{ color: colors.bad }}>{dnsResult.error}</div>
                          ) : (
                            <>
                              {dnsResult.vulnerableCount > 0 && (
                                <div style={{ color: colors.bad, fontWeight: 600, marginBottom: 2 }}>
                                  {dnsResult.vulnerableCount} confirmed finding(s) added below.
                                </div>
                              )}
                              {dnsResult.checks.map((c: any) => (
                                <div key={c.checkId} style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                                  <span style={{
                                    color: c.verdict === "VULNERABLE" ? colors.bad : c.verdict === "NOT_VULNERABLE" ? colors.ok : colors.warn,
                                    fontWeight: 600, minWidth: 130,
                                  }}>{c.verdict.replace("_", " ")}</span>
                                  <span><b>{c.checkId}</b> {c.title}{c.description ? ` — ${c.description}` : ""}</span>
                                </div>
                              ))}
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })()}

        {canWork && (
          <form onSubmit={register} noValidate className="sep">
            {role === "ADMIN" && (
              <div className="note-box" style={{ marginBottom: 14 }}>
                <b>Practice lab (OWASP Juice Shop).</b> Our own copy runs in Docker on a private lab network, so only a <b>lab asset</b> may use that
                address. Click the button to fill in the values, then press Register target.{" "}
                <Btn small kind="ghost" onClick={() => { setTForm(JUICE_SHOP); vT.reset(); setNotes({}); }}>Fill in Juice Shop values</Btn>
              </div>
            )}
            <Grid min={230}>
              <Field label="Target" required error={vT.errors.value} hint="A domain, URL, public IP or a /24 range. Not 127.0.0.1 or private addresses.">
                <input value={tForm.value} placeholder="app.example.com"
                       onChange={(e) => { setTForm({ ...tForm, value: e.target.value }); vT.clear("value"); }} />
              </Field>
              <Field label="Base URL" hint="Optional. Use it when the site is not on https port 443, e.g. http://host:3000. Must be on the target's own host.">
                <input value={tForm.baseUrl} placeholder="https://app.example.com"
                       onChange={(e) => setTForm({ ...tForm, baseUrl: e.target.value })} />
              </Field>
              <Field label="Label">
                <input value={tForm.label} placeholder="Optional" onChange={(e) => setTForm({ ...tForm, label: e.target.value })} />
              </Field>
              {role === "ADMIN" && (
                <Field label="Lab asset" hint="Our own practice target only. Allows the private lab address.">
                  <input type="checkbox" checked={tForm.lab} onChange={(e) => setTForm({ ...tForm, lab: e.target.checked })} /> This is a lab asset
                </Field>
              )}
              {role === "ADMIN" && (
                <Field label="Shared-host exception"
                       hint="Use ONLY when this real, authorized site happens to resolve to our own server (e.g. shared hosting). A signed authorization covering it is still required; this does not allow any private/loopback/reserved address.">
                  <input type="checkbox" checked={tForm.sharedHostException}
                         onChange={(e) => setTForm({ ...tForm, sharedHostException: e.target.checked })} /> Allow this target even though it resolves to our server
                </Field>
              )}
            </Grid>
            <div style={mr}><Btn type="submit" disabled={!tForm.value.trim()}>Register target</Btn></div>
            <Msg err={n("register").err} ok={n("register").ok} />
          </form>
        )}
      </Card>
      )}

      {/* ---------------- Authorizations ---------------- */}
      {stepTab === 2 && (
      <Card step={2} title="Written authorizations">
        <p className="help">
          Ownership proof is not permission. A scan needs a signed authorization covering the target, the method and the time window.
          Flow: draft → submit → approved by a manager/admin.
        </p>
        {auths.length === 0 && <Empty>No authorizations yet.</Empty>}
        {auths.map((a) => (
          <div key={a.id} style={{ borderTop: `1px solid ${colors.border}`, padding: "14px 0", fontSize: 13 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
              <strong style={{ fontSize: 14 }}>{a.title}</strong><Badge text={a.status} />
            </div>
            <div style={{ color: colors.muted, marginTop: 5, lineHeight: 1.7 }}>
              Methods: {a.permittedMethods.join(", ")} · Active: {a.allowActive ? "allowed" : "no"} · Authenticated: {a.allowAuthenticated ? "allowed" : "no"} · Window: {fmt(a.windowStart)} → {fmt(a.windowEnd)}<br />
              Targets: {a.targetIds.map(targetName).join(", ")}{a.excludedAssets.length ? ` · Excluded: ${a.excludedAssets.join(", ")}` : ""}<br />
              Approver: {a.approverName} ({a.approverContact}) · Emergency: {a.emergencyContact} · Evidence: {a.evidenceRef}<br />
              Requested by {a.requestedBy}{a.approvedBy ? ` · decided by ${a.approvedBy}` : ""}{a.decisionNote ? ` · "${a.decisionNote}"` : ""}
            </div>
            <div style={{ marginTop: 10 }}>
              {a.status === "DRAFT" && canWork && <Btn small onClick={() => run("auth", () => api.submitAuthorization(a.id), "Submitted for approval.")}>Submit for approval</Btn>}
              {a.status === "PENDING_APPROVAL" && canDecide(role) && (
                <>
                  <Btn small onClick={() => run("auth", () => api.approveAuthorization(a.id, "Approved"), "Authorization approved.")}>Approve</Btn>
                  <Btn small kind="danger" onClick={() => run("auth", () => api.rejectAuthorization(a.id, "Rejected"), "Authorization rejected.")}>Reject</Btn>
                </>
              )}
              {a.status === "SIGNED" && canDecide(role) && (
                <Btn small kind="danger" onClick={() => run("auth", () => api.revokeAuthorization(a.id, "Revoked"), "Authorization revoked.")}>Revoke</Btn>
              )}
            </div>
          </div>
        ))}
        <Msg err={n("auth").err} ok={n("auth").ok} />

        {canWork && (
          <form onSubmit={createAuth} noValidate className="sep">
            <strong style={{ fontSize: 14 }}>New authorization</strong>
            <div style={{ height: 12 }} />
            <Grid min={230}>
              <Field label="Title" required error={vA.errors.title}><input value={aForm.title} onChange={(e) => setA("title", e.target.value)} /></Field>
              <Field label="Client approver name" required error={vA.errors.approverName}><input value={aForm.approverName} onChange={(e) => setA("approverName", e.target.value)} /></Field>
              <Field label="Approver contact" required error={vA.errors.approverContact}><input value={aForm.approverContact} onChange={(e) => setA("approverContact", e.target.value)} /></Field>
              <Field label="Emergency contact" required error={vA.errors.emergencyContact}><input value={aForm.emergencyContact} onChange={(e) => setA("emergencyContact", e.target.value)} /></Field>
              <Field label="Evidence of approval" required error={vA.errors.evidenceRef} hint="Reference such as a ticket or e-mail id"><input value={aForm.evidenceRef} onChange={(e) => setA("evidenceRef", e.target.value)} /></Field>
              <Field label="Testing starts" required error={vA.errors.windowStart}><input type="datetime-local" value={aForm.windowStart} onChange={(e) => setA("windowStart", e.target.value)} /></Field>
              <Field label="Testing ends" required error={vA.errors.windowEnd}><input type="datetime-local" value={aForm.windowEnd} onChange={(e) => setA("windowEnd", e.target.value)} /></Field>
              <Field label="Excluded assets" hint="Comma separated"><input value={aForm.excluded} onChange={(e) => setA("excluded", e.target.value)} /></Field>
            </Grid>
            <div style={{ marginTop: 14, fontSize: 13 }}>
              <b>Permitted methods</b><span className="req">*</span>{" "}
              {METHODS.map((m) => (
                <label key={m} style={{ marginRight: 14 }}>
                  <input type="checkbox" checked={aForm.methods.includes(m)} onChange={() => setA("methods", toggle(aForm.methods, m))} /> {m}
                </label>
              ))}
              {vA.errors.methods && <div className="field-error" role="alert">{vA.errors.methods}</div>}
              <div style={{ marginTop: 8 }}>
                <label style={{ marginRight: 16 }}>
                  <input type="checkbox" checked={aForm.allowActive} onChange={(e) => setA("allowActive", e.target.checked)} /> allow ACTIVE testing
                </label>
                <label>
                  <input type="checkbox" checked={aForm.allowAuthenticated} onChange={(e) => setA("allowAuthenticated", e.target.checked)} /> allow AUTHENTICATED testing (a login/token the client gives us)
                </label>
              </div>
            </div>
            <div style={{ marginTop: 14, fontSize: 13 }}>
              <b>Targets in scope</b><span className="req">*</span>{" "}
              {targets.length === 0 && <span style={{ color: colors.muted }}>register a target first</span>}
              {targets.map((t) => (
                <label key={t.id} style={{ marginRight: 14 }}>
                  <input type="checkbox" checked={aForm.targetIds.includes(t.id)} onChange={() => setA("targetIds", toggle(aForm.targetIds, t.id))} /> {t.value}
                </label>
              ))}
              {vA.errors.targetIds && <div className="field-error" role="alert">{vA.errors.targetIds}</div>}
            </div>
            <div style={mr}>
              <Btn type="submit" disabled={!aForm.title.trim() || !aForm.approverName.trim() || !aForm.approverContact.trim()
                || !aForm.emergencyContact.trim() || !aForm.evidenceRef.trim() || !aForm.windowStart || !aForm.windowEnd
                || aForm.methods.length === 0 || aForm.targetIds.length === 0}>Create draft</Btn>
            </div>
            <Msg err={n("authForm").err} ok={n("authForm").ok} />
          </form>
        )}
      </Card>
      )}

      {/* ---------------- Scan ---------------- */}
      {canWork && stepTab === 3 && (
        <Card step={3} title="Start a scan">
          <p className="help">
            The gate must pass first. A permitted request is queued (one run per tool) and the background worker runs each tool in
            its own container. WEB = Nuclei + ZAP, API = Nuclei, TLS = testssl, NETWORK = Nmap. Only what the tools actually report is recorded.
          </p>
          <form onSubmit={startScan} noValidate>
            <div className="row" style={{ alignItems: "flex-start" }}>
              <div style={{ width: 260 }}>
                <Field label="Target" required error={vS.errors.targetId}>
                  <select value={scan.targetId} onChange={(e) => { setScan({ ...scan, targetId: e.target.value }); vS.clear("targetId"); }}>
                    <option value="">Select target…</option>
                    {targets.map((t) => <option key={t.id} value={t.id}>{t.value}</option>)}
                  </select>
                </Field>
              </div>
              <div style={{ width: 130 }}>
                <Field label="Method">
                  <select value={scan.category} onChange={(e) => {
                    const category = e.target.value;
                    setScan({ ...scan, category, mode: MODE_MATTERS(category) ? scan.mode : "PASSIVE" });
                  }}>
                    {METHODS.map((m) => <option key={m}>{m}</option>)}
                  </select>
                </Field>
              </div>
              {MODE_MATTERS(scan.category) && (
                <div style={{ width: 130 }}>
                  <Field label="Mode">
                    <select value={scan.mode} onChange={(e) => setScan({ ...scan, mode: e.target.value })}>
                      <option>PASSIVE</option><option>ACTIVE</option>
                    </select>
                  </Field>
                </div>
              )}
            </div>
            <div style={mr}><Btn type="submit" disabled={!scan.targetId}>Request scan</Btn></div>
            <Msg err={n("scan").err} ok={n("scan").ok} />
          </form>
        </Card>
      )}

      {stepTab === 3 && (
      <>
      {/* ---------------- Scans ---------------- */}
      <Card title="Scans" right={
        <span>
          <Btn kind="ghost" small onClick={load}>Refresh</Btn>
          {canDecide(role) && runs.length > 0 && <Btn kind="ghost" small onClick={clearScans}>Clear scans</Btn>}
        </span>
      }>
        {runs.length === 0
          ? <Empty>No scans yet.</Empty>
          : runs.map((r) => (
            <div key={r.id} style={{ fontSize: 13, padding: "10px 0", borderBottom: `1px solid ${colors.border}` }}>
              <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                <Badge text={r.status} />
                <b>{r.tool}</b> · {r.category} · {r.mode}{r.purpose && r.purpose !== "SCAN" ? ` · ${r.purpose.toLowerCase()}` : ""} · {r.targetHost}
                <span style={{ color: colors.muted }}>
                  started {fmt(r.startedAt)} · ended {fmt(r.endedAt)}{r.status === "COMPLETED" ? ` · ${r.findingCount} finding(s)` : ""}
                </span>
                {canWork && (r.status === "QUEUED" || r.status === "RUNNING") && (
                  <Btn kind="ghost" small onClick={() => run("runs", () => api.stopScan(r.id), "Scan stopped.")}>Stop</Btn>
                )}
              </div>
              {r.error && <div style={{ color: colors.bad, marginTop: 4 }}>{r.error}</div>}
            </div>
          ))}
        <Msg err={n("runs").err} ok={n("runs").ok} />
      </Card>

      {/* ---------------- Schedules ---------------- */}
      {canWork && (
        <Card title="Recurring scans">
          <p className="help">
            A schedule only asks for a scan on time. Every run still passes the full gate (signed
            authorization, window, method, fresh DNS). After 3 refusals in a row it switches itself off.
          </p>
          {scheds.map((s) => (
            <div key={s.id} style={{ fontSize: 13, padding: "8px 0", borderBottom: `1px solid ${colors.border}` }}>
              <b>{targetName(s.targetId)}</b> · {s.category} · {s.mode} · every {s.intervalDays} day(s) · next {fmt(s.nextRunAt)}{" "}
              {s.enabled ? <Badge text="COMPLETED" /> : <Badge text="STOPPED" />}
              <span style={{ marginLeft: 8 }}>
                <Btn small kind="ghost" onClick={() => run("schedList", () => api.enableSchedule(s.id, !s.enabled))}>{s.enabled ? "Pause" : "Resume"}</Btn>
                <Btn small kind="ghost" onClick={() => run("schedList", () => api.deleteSchedule(s.id), "Schedule deleted.")}>Delete</Btn>
              </span>
              {s.lastResult && <div style={{ color: colors.muted }}>Last: {s.lastResult}</div>}
            </div>
          ))}
          <Msg err={n("schedList").err} ok={n("schedList").ok} />
          <form noValidate className="sep"
                onSubmit={(e) => {
                  e.preventDefault();
                  setNotes({});
                  if (!vSch.check({
                    targetId: { label: "Target", value: sForm.targetId },
                    intervalDays: { label: "Repeat every (days)", value: String(sForm.intervalDays || "") },
                  })) return;
                  run("sched", () => api.createSchedule(id, { ...sForm, intervalDays: Number(sForm.intervalDays) }), "Schedule created. First run in about 10 minutes.");
                }}>
            <div className="row" style={{ alignItems: "flex-start" }}>
              <div style={{ width: 240 }}>
                <Field label="Target" required error={vSch.errors.targetId}>
                  <select value={sForm.targetId} onChange={(e) => { setSForm({ ...sForm, targetId: e.target.value }); vSch.clear("targetId"); }}>
                    <option value="">Select target…</option>
                    {targets.map((t) => <option key={t.id} value={t.id}>{t.value}</option>)}
                  </select>
                </Field>
              </div>
              <div style={{ width: 120 }}>
                <Field label="Method">
                  <select value={sForm.category} onChange={(e) => {
                    const category = e.target.value;
                    setSForm({ ...sForm, category, mode: MODE_MATTERS(category) ? sForm.mode : "PASSIVE" });
                  }}>
                    {METHODS.map((m) => <option key={m}>{m}</option>)}
                  </select>
                </Field>
              </div>
              {MODE_MATTERS(sForm.category) && (
                <div style={{ width: 120 }}>
                  <Field label="Mode">
                    <select value={sForm.mode} onChange={(e) => setSForm({ ...sForm, mode: e.target.value })}>
                      <option>PASSIVE</option><option>ACTIVE</option>
                    </select>
                  </Field>
                </div>
              )}
              <div style={{ width: 150 }}>
                <Field label="Repeat every (days)" required error={vSch.errors.intervalDays}>
                  <input type="number" min={1} max={365} value={sForm.intervalDays}
                         onChange={(e) => { setSForm({ ...sForm, intervalDays: Number(e.target.value) }); vSch.clear("intervalDays"); }} />
                </Field>
              </div>
            </div>
            <div style={mr}><Btn type="submit" disabled={!sForm.targetId}>Add schedule</Btn></div>
            <Msg err={n("sched").err} ok={n("sched").ok} />
          </form>
        </Card>
      )}

      {/* ---------------- Findings ---------------- */}
      <Card title={`Findings (${findings.length})`}
            right={
              <span>
                {canWork && <Btn small kind="ghost" onClick={() => { setManualFindingOpen((v) => !v); setNotes({}); }}>Add manual finding</Btn>}
                <Btn small kind="ghost" onClick={() => run("report", () => api.downloadReport(id, false), "Report downloaded (confirmed findings only).")}>PDF report</Btn>
                {canWork && <Btn small kind="ghost" onClick={() => run("report", () => api.downloadReport(id, true), "Draft report downloaded, including UNCONFIRMED findings.")}>Draft incl. candidates</Btn>}
                {canDecide(role) && findings.length > 0 && <Btn small kind="ghost" onClick={clearFindings}>Clear findings</Btn>}
              </span>
            }>
        <p className="help">
          {canWork
            ? <>Scanner output is a <b>candidate</b> until you confirm it; clients only see confirmed findings. The same issue found again is not duplicated.
                After a fix is reported, <b>Request retest</b> re-runs only the tool that found it.</>
            : <>Reported issues with how to fix them. Mark an issue <b>In progress</b> or <b>Fixed</b> when you act on it; a tester will re-check it.</>}
        </p>
        {canWork && manualFindingOpen && (
          <form className="sep" noValidate onSubmit={async (e) => {
            e.preventDefault();
            setNotes({});
            if (!vMf.check({
              title: { label: "Title", value: manualFindingForm.title },
            })) return;
            const ok = await run("manualFinding", () => api.createManualFinding(id, manualFindingForm),
                "Finding added.");
            if (ok) { setManualFindingForm(blankManualFinding); setManualFindingOpen(false); load(); }
          }}>
            <p className="help" style={{ marginTop: 0 }}>
              Log an issue you found by manual review (DevTools, manual probing) that no scanner or probe catches —
              e.g. sensitive data leaking in a login response. It is added already confirmed, visible to the client.
            </p>
            <Grid min={200}>
              <Field label="Target (optional)">
                <select value={manualFindingForm.targetId} onChange={(e) => setManualFindingForm({ ...manualFindingForm, targetId: e.target.value })}>
                  <option value="">No specific target</option>
                  {targets.map((t) => <option key={t.id} value={t.id}>{t.value}</option>)}
                </select>
              </Field>
              <Field label="Severity" required>
                <select value={manualFindingForm.severity} onChange={(e) => setManualFindingForm({ ...manualFindingForm, severity: e.target.value })}>
                  {SEV_ORDER.map((s) => <option key={s}>{s}</option>)}
                </select>
              </Field>
              <Field label="Title" required error={vMf.errors.title} hint="e.g. Password and user ID leak in login response">
                <input value={manualFindingForm.title} onChange={(e) => { setManualFindingForm({ ...manualFindingForm, title: e.target.value }); vMf.clear("title"); }} />
              </Field>
              <Field label="Where" hint="e.g. POST /api/v1/auth/customer/login response body">
                <input value={manualFindingForm.location} onChange={(e) => setManualFindingForm({ ...manualFindingForm, location: e.target.value })} />
              </Field>
            </Grid>
            <Field label="What (description)">
              <textarea rows={3} style={{ width: "100%" }} value={manualFindingForm.description}
                        onChange={(e) => setManualFindingForm({ ...manualFindingForm, description: e.target.value })} />
            </Field>
            <Field label="How to fix (remediation)">
              <textarea rows={2} style={{ width: "100%" }} value={manualFindingForm.remediation}
                        onChange={(e) => setManualFindingForm({ ...manualFindingForm, remediation: e.target.value })} />
            </Field>
            <div style={mr}>
              <Btn type="submit" small>Add finding</Btn>
              <Btn small kind="ghost" onClick={() => { setManualFindingOpen(false); setNotes({}); }}>Cancel</Btn>
            </div>
            <Msg err={n("manualFinding").err} ok={n("manualFinding").ok} />
          </form>
        )}
        <Msg err={n("report").err} ok={n("report").ok} />
        <div className="row" style={{ margin: "12px 0" }}>
          <select style={{ width: 160 }} value={fFilter.severity || ""} onChange={(e) => setFFilter({ ...fFilter, severity: e.target.value || undefined })}>
            <option value="">All severities</option>
            {SEV_ORDER.map((s) => <option key={s}>{s}</option>)}
          </select>
          <select style={{ width: 170 }} value={fFilter.status || ""} onChange={(e) => setFFilter({ ...fFilter, status: e.target.value || undefined })}>
            <option value="">All statuses</option>
            {["OPEN", "IN_PROGRESS", "FIXED", "RETEST_PASS", "RETEST_FAIL", "CLOSED", "FALSE_POSITIVE"].map((s) => <option key={s}>{s}</option>)}
          </select>
          <select style={{ width: 140 }} value={fFilter.tool || ""} onChange={(e) => setFFilter({ ...fFilter, tool: e.target.value || undefined })}>
            <option value="">All tools</option>
            {["nuclei", "zap", "zap-api", "testssl", "nmap", "auth-logic", "idor-logic", "idenum-logic", "privesc-logic", "registration-logic", "authbypass-logic", "errdisclosure-logic", "upload-logic", "biz-logic", "otp-logic", "dns-hygiene", "default-creds", "dependency-scan", "manual"].map((s) => <option key={s}>{s}</option>)}
          </select>
        </div>
        {findings.length === 0
          ? <Empty>No findings.</Empty>
          : sortedFindings.map((f) => (
            <div key={f.id} style={{ fontSize: 13, padding: "10px 0", borderBottom: `1px solid ${colors.border}` }}>
              <div style={{ display: "flex", gap: 10, alignItems: "center", cursor: "pointer", flexWrap: "wrap" }}
                   onClick={async () => {
                     setNotes({});
                     if (openFinding === f.id) { setOpenFinding(null); setFDetail(null); return; }
                     setOpenFinding(f.id); setNote("");
                     try { setFDetail(await api.finding(f.id)); } catch { setFDetail(null); }
                   }}>
                <Badge text={f.severity} />
                <Badge text={f.status} />
                {!f.validated && <span style={{ fontSize: 11, color: colors.warn, fontWeight: 600 }}>UNCONFIRMED</span>}
                <b>{f.title}</b>
                <span style={{ color: colors.muted }}>{f.tool} · last seen {fmt(f.lastSeenAt)}</span>
              </div>
              {openFinding === f.id && (
                <div style={{ marginTop: 10, paddingLeft: 4, lineHeight: 1.6 }}>
                  {f.location && <div><b>Where:</b> <span style={{ wordBreak: "break-all" }}>{f.location}</span></div>}
                  {f.description && <div><b>What:</b> {f.description}</div>}
                  {f.remediation && <div><b>How to fix:</b> {f.remediation}</div>}
                  {f.referenceIds && <div style={{ color: colors.muted }}><b>References:</b> {f.referenceIds}</div>}
                  {f.fixNotes && <div><b>Notes:</b> {f.fixNotes}</div>}
                  {fDetail?.retests?.length > 0 && (
                    <div style={{ marginTop: 4 }}><b>Retests:</b>
                      {fDetail.retests.map((r: any, i: number) => (
                        <div key={i} style={{ color: r.result === "PASS" ? colors.ok : colors.bad }}>
                          {fmt(r.testedAt)} · {r.result} · {r.notes}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="row" style={{ marginTop: 10 }}>
                    <input style={{ width: 260 }} placeholder="Note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
                    {canWork && !f.validated && f.status !== "FALSE_POSITIVE" && (
                      <span>
                        <Btn small onClick={() => run("findings", () => api.validateFinding(f.id, true, note), "Confirmed. The client can now see it.")}>Confirm</Btn>
                        <Btn small kind="ghost" onClick={() => run("findings", () => api.validateFinding(f.id, false, note), "Dismissed as a false positive.")}>False positive</Btn>
                      </span>
                    )}
                    {(canWork ? f.validated || true : f.validated) && [
                      f.status === "OPEN" || f.status === "RETEST_FAIL" ? ["IN_PROGRESS", "Start fixing"] : null,
                      f.status === "OPEN" || f.status === "IN_PROGRESS" || f.status === "RETEST_FAIL" ? ["FIXED", "Mark fixed"] : null,
                      canWork && f.status === "RETEST_PASS" ? ["CLOSED", "Close"] : null,
                      canWork && (f.status === "CLOSED" || f.status === "FALSE_POSITIVE" || f.status === "FIXED") ? ["OPEN", "Reopen"] : null,
                    ].filter(Boolean).map((x: any) => (
                      <Btn key={x[0]} small kind="ghost" onClick={() => run("findings", () => api.setFindingStatus(f.id, x[0], note), `Status: ${x[0]}`)}>{x[1]}</Btn>
                    ))}
                    {canWork && f.status === "FIXED" && (
                      <Btn small onClick={async () => {
                        const r = await run("findings", () => api.retestFinding(f.id));
                        if (r) say("findings", { ok: `Retest queued (${r.effectiveMode}). The result appears here when the scan finishes.` });
                      }}>Request retest</Btn>
                    )}
                  </div>
                  <Msg err={n("findings").err} ok={n("findings").ok} />
                </div>
              )}
            </div>
          ))}
      </Card>
      </>
      )}
    </main>
  );
}
