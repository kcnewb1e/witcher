import React, { useEffect, useRef, useState } from "react";
import {
  X,
  Cpu,
  ArrowsClockwise,
  PlugsConnected,
  CheckCircle,
  WarningOctagon,
  Eye,
  EyeSlash,
  ShieldCheck,
  Sparkle,
} from "@phosphor-icons/react";
import { animate } from "animejs";
import { apiFetch } from "../utils/api";
import { animateModalIn, prefersReducedMotion } from "../utils/motion";
import {
  AIConfigPublic,
  AIModelOption,
  AIProviderId,
  AITestResult,
  ForensicGraph,
  IntelConfigPublic,
  RescoreSummary,
} from "../types";

interface Props {
  activeCaseId?: string;
  initialConfig: AIConfigPublic | null;
  onClose: () => void;
  onSaved: (cfg: AIConfigPublic) => void;
  onRescored: (graph: ForensicGraph, summary: RescoreSummary) => void;
}

const PROVIDER_DEFAULTS: Record<AIProviderId, { label: string; sub: string; baseUrl: string; model: string }> = {
  heuristic: {
    label: "Heuristic (Offline)",
    sub: "Deterministic rules, 0 outbound calls",
    baseUrl: "",
    model: "heuristic-v1",
  },
  openai: {
    label: "OpenAI Compatible",
    sub: "OpenAI, OpenRouter, LiteLLM, vLLM",
    baseUrl: "https://api.openai.com/v1",
    model: "gpt-4o-mini",
  },
  gemini: {
    label: "Google Gemini",
    sub: "Generative Language REST API",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta",
    model: "gemini-2.0-flash",
  },
  ollama: {
    label: "Ollama (Local)",
    sub: "Self-hosted local inference",
    baseUrl: "http://ollama:11434",
    model: "llama3.2",
  },
};

export const AISettingsModal: React.FC<Props> = ({
  activeCaseId,
  initialConfig,
  onClose,
  onSaved,
  onRescored,
}) => {
  const [provider, setProvider] = useState<AIProviderId>(initialConfig?.provider ?? "heuristic");
  const [baseUrl, setBaseUrl] = useState(initialConfig?.base_url ?? "");
  const [apiKey, setApiKey] = useState("");
  const [clearApiKey, setClearApiKey] = useState(false);
  const [showKey, setShowKey] = useState(false);
  const [model, setModel] = useState(initialConfig?.model ?? "heuristic-v1");
  const [redactPii, setRedactPii] = useState(initialConfig?.redact_pii ?? true);
  const [threshold, setThreshold] = useState(initialConfig?.noise_threshold ?? 0.75);

  const [savedPreview, setSavedPreview] = useState(initialConfig?.api_key_preview ?? "");
  const [hasSavedKey, setHasSavedKey] = useState(initialConfig?.has_api_key ?? false);

  const [intelConfig, setIntelConfig] = useState<IntelConfigPublic | null>(null);
  const [intelExternal, setIntelExternal] = useState(false);
  const [abuseKey, setAbuseKey] = useState("");
  const [vtKey, setVtKey] = useState("");
  const [clearIntelKeys, setClearIntelKeys] = useState(false);
  const [showIntelPanel, setShowIntelPanel] = useState(false);

  const [models, setModels] = useState<AIModelOption[]>([]);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [rescoring, setRescoring] = useState(false);

  const [testResult, setTestResult] = useState<AITestResult | null>(null);
  const [statusMessage, setStatusMessage] = useState<string>("");
  const [error, setError] = useState<string>("");
  const backdropRef = useRef<HTMLDivElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const feedbackRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => animateModalIn(backdropRef.current, panelRef.current), []);

  useEffect(() => {
    const el = feedbackRef.current;
    if (!el || prefersReducedMotion() || (!testResult && !statusMessage && !error)) return;
    const anim = animate(el, {
      opacity: [0, 1],
      translateY: [6, 0],
      duration: 200,
      ease: "outExpo",
    });
    return () => {
      anim.pause();
    };
  }, [testResult, statusMessage, error]);

  useEffect(() => {
    apiFetch("/api/intel/config")
      .then((r) => (r.ok ? r.json() : null))
      .then((cfg: IntelConfigPublic | null) => {
        if (!cfg) return;
        setIntelConfig(cfg);
        setIntelExternal(cfg.external_enabled);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (initialConfig) return;
    apiFetch("/api/ai/config")
      .then((r) => (r.ok ? r.json() : null))
      .then((cfg: AIConfigPublic | null) => {
        if (!cfg) return;
        setProvider(cfg.provider);
        setBaseUrl(cfg.base_url);
        setModel(cfg.model);
        setRedactPii(cfg.redact_pii);
        setThreshold(cfg.noise_threshold);
        setSavedPreview(cfg.api_key_preview);
        setHasSavedKey(cfg.has_api_key);
      })
      .catch(() => {});
  }, [initialConfig]);

  function handleSelectProvider(next: AIProviderId) {
    setProvider(next);
    setBaseUrl(PROVIDER_DEFAULTS[next].baseUrl);
    setModel(PROVIDER_DEFAULTS[next].model);
    setModels([]);
    setTestResult(null);
    setError("");
    setStatusMessage("");
  }

  async function handleFetchModels() {
    setError("");
    setStatusMessage("");
    setFetchingModels(true);
    try {
      const res = await apiFetch("/api/ai/models", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider,
          base_url: baseUrl.trim() || PROVIDER_DEFAULTS[provider].baseUrl,
          api_key: apiKey.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      const list: AIModelOption[] = data.models || [];
      setModels(list);
      if (list.length > 0 && !list.some((m) => m.id === model)) {
        setModel(list[0].id);
      }
      setStatusMessage(`Fetched ${list.length} model(s) from ${provider}.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to fetch models");
    } finally {
      setFetchingModels(false);
    }
  }

  async function handleTestConnection() {
    setError("");
    setStatusMessage("");
    setTestResult(null);
    setTesting(true);
    try {
      const res = await apiFetch("/api/ai/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider,
          base_url: baseUrl.trim() || PROVIDER_DEFAULTS[provider].baseUrl,
          api_key: apiKey.trim() || undefined,
          model: model.trim() || PROVIDER_DEFAULTS[provider].model,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setTestResult(data as AITestResult);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Connection test failed");
    } finally {
      setTesting(false);
    }
  }

  async function saveConfig(): Promise<AIConfigPublic> {
    if (showIntelPanel || abuseKey.trim() || vtKey.trim() || clearIntelKeys || (intelConfig && intelExternal !== intelConfig.external_enabled)) {
      const intelRes = await apiFetch("/api/intel/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          external_enabled: intelExternal,
          abuseipdb_key: abuseKey.trim() || undefined,
          virustotal_key: vtKey.trim() || undefined,
          clear_keys: clearIntelKeys,
        }),
      });
      if (intelRes.ok) {
        const updatedIntel = (await intelRes.json()) as IntelConfigPublic;
        setIntelConfig(updatedIntel);
        setAbuseKey("");
        setVtKey("");
        setClearIntelKeys(false);
      }
    }

    const res = await apiFetch("/api/ai/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        provider,
        base_url: baseUrl.trim() || PROVIDER_DEFAULTS[provider].baseUrl,
        api_key: apiKey.trim() || undefined,
        clear_api_key: clearApiKey,
        model: model.trim() || PROVIDER_DEFAULTS[provider].model,
        redact_pii: redactPii,
        noise_threshold: threshold,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || `HTTP ${res.status}`);
    }
    const cfg = data as AIConfigPublic;
    setSavedPreview(cfg.api_key_preview);
    setHasSavedKey(cfg.has_api_key);
    setApiKey("");
    setClearApiKey(false);
    onSaved(cfg);
    return cfg;
  }

  async function handleSaveOnly() {
    setError("");
    setStatusMessage("");
    setSaving(true);
    try {
      const cfg = await saveConfig();
      setStatusMessage(`Saved runtime AI engine: ${cfg.engine_label}`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save config");
    } finally {
      setSaving(false);
    }
  }

  async function handleSaveAndRescore() {
    if (!activeCaseId) return;
    setError("");
    setStatusMessage("");
    setRescoring(true);
    try {
      await saveConfig();
      const res = await apiFetch(`/api/cases/${encodeURIComponent(activeCaseId)}/rescore`, {
        method: "POST",
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      onRescored(data.graph as ForensicGraph, data.summary as RescoreSummary);
      const s = data.summary as RescoreSummary;
      setStatusMessage(
        `Re-scored ${s.rescored_nodes} nodes via ${s.engine} (LLM scored: ${s.llm_scored_nodes}, node noise: ${s.node_noise_before} -> ${s.node_noise_after}).`
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to re-score active case");
    } finally {
      setRescoring(false);
    }
  }

  const isExternalCloud = provider === "openai" || provider === "gemini";

  return (
    <div ref={backdropRef} className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div ref={panelRef} className="w-full max-w-3xl bg-[#0E121A] border border-[#242D40] rounded shadow-2xl overflow-hidden flex flex-col">
        <div className="px-5 py-3.5 border-b border-[#1C2333] bg-[#121722] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Cpu weight="duotone" className="w-4.5 h-4.5 text-sky-400" />
            <span className="font-semibold text-sm text-slate-100">AI Relevance Engine Config</span>
            <span
              className={`px-2 py-0.5 rounded-sm font-mono-tech text-[10px] border ${
                isExternalCloud
                  ? "bg-amber-950/60 border-amber-700 text-amber-300"
                  : "bg-emerald-950/50 border-emerald-700 text-emerald-300"
              }`}
              title="Indicates whether telemetry stays local or leaves host"
            >
              {isExternalCloud ? "EXTERNAL CLOUD" : "LOCAL ENGINE"}
            </span>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-200" aria-label="Close">
            <X weight="bold" className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 text-xs overflow-y-auto max-h-[82vh]">
          {/* Provider Cards */}
          <div>
            <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-2">
              Provider Adapter
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {(Object.keys(PROVIDER_DEFAULTS) as AIProviderId[]).map((pid) => {
                const info = PROVIDER_DEFAULTS[pid];
                const active = provider === pid;
                return (
                  <button
                    key={pid}
                    type="button"
                    onClick={() => handleSelectProvider(pid)}
                    className={`text-left p-2.5 rounded border transition ${
                      active
                        ? "bg-[#162235] border-sky-500 text-slate-100"
                        : "bg-[#0B0F16] border-[#1C2333] text-slate-400 hover:border-[#2C374E]"
                    }`}
                  >
                    <div className="font-semibold text-[11px]">{info.label}</div>
                    <div className="text-[10px] text-slate-500 mt-0.5 leading-snug">{info.sub}</div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Data Governance Banner */}
          <div
            className={`px-3 py-2 rounded border font-mono-tech text-[11px] flex items-start gap-2 ${
              isExternalCloud
                ? "bg-amber-950/25 border-amber-800/80 text-amber-200"
                : "bg-emerald-950/20 border-emerald-800/70 text-emerald-300"
            }`}
          >
            {isExternalCloud ? (
              <WarningOctagon weight="duotone" className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
            ) : (
              <ShieldCheck weight="duotone" className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
            )}
            <div>
              {isExternalCloud
                ? "External LLM receives redacted node snippets (max 240 chars). Raw SHA-256 evidence and kill chain stage remain deterministic."
                : "All telemetry stays inside local infrastructure. API keys are held in backend memory only and never written to SQLite."}
            </div>
          </div>

          {provider !== "heuristic" && (
            <div className="space-y-3 bg-[#090C11] border border-[#1C2333] rounded p-3.5">
              {/* Base URL */}
              <div>
                <label className="block text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                  Base URL
                </label>
                <input
                  type="url"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder={PROVIDER_DEFAULTS[provider].baseUrl}
                  className="w-full px-3 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                />
              </div>

              {/* API Key */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[10px] uppercase tracking-wider text-slate-400">
                    API Key {provider === "ollama" ? "(optional)" : ""}
                  </label>
                  {hasSavedKey && !clearApiKey && (
                    <div className="flex items-center gap-2 font-mono-tech text-[10px]">
                      <span className="text-emerald-400">Saved: {savedPreview}</span>
                      <button
                        type="button"
                        onClick={() => {
                          setClearApiKey(true);
                          setApiKey("");
                        }}
                        className="text-red-400 hover:underline"
                      >
                        Clear
                      </button>
                    </div>
                  )}
                  {clearApiKey && (
                    <span className="font-mono-tech text-[10px] text-amber-400">
                      Key will be cleared on save
                    </span>
                  )}
                </div>
                <div className="relative">
                  <input
                    type={showKey ? "text" : "password"}
                    value={apiKey}
                    onChange={(e) => {
                      setApiKey(e.target.value);
                      setClearApiKey(false);
                    }}
                    placeholder={
                      hasSavedKey && !clearApiKey
                        ? "Leave blank to keep saved in-memory key"
                        : "Enter provider API key"
                    }
                    className="w-full pl-3 pr-9 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((s) => !s)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
                    title="Show or hide API key"
                  >
                    {showKey ? <EyeSlash weight="duotone" className="w-4 h-4" /> : <Eye weight="duotone" className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {/* Model + Fetch Models */}
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-[10px] uppercase tracking-wider text-slate-400">
                    Model ID
                  </label>
                  <button
                    type="button"
                    onClick={handleFetchModels}
                    disabled={fetchingModels}
                    className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-[#131823] border border-sky-800 hover:border-sky-500 text-sky-300 font-mono-tech text-[11px] disabled:opacity-50"
                  >
                    <ArrowsClockwise weight="duotone" className={`w-3.5 h-3.5 ${fetchingModels ? "animate-spin" : ""}`} />
                    {fetchingModels ? "Fetching..." : "Fetch Models"}
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                    placeholder={PROVIDER_DEFAULTS[provider].model}
                    className="px-3 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                  />
                  <select
                    value={models.some((m) => m.id === model) ? model : ""}
                    onChange={(e) => {
                      if (e.target.value) setModel(e.target.value);
                    }}
                    disabled={models.length === 0}
                    className="px-2.5 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-300 disabled:opacity-50"
                    title="Select from fetched provider models"
                  >
                    <option value="">
                      {models.length > 0
                        ? `Select fetched model (${models.length})`
                        : "Click Fetch Models to list"}
                    </option>
                    {models.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}

          {/* Threshold & Redaction */}
          <div className="flex flex-wrap items-center justify-between gap-3 bg-[#090C11] border border-[#1C2333] rounded px-3.5 py-2.5">
            <label className="inline-flex items-center gap-2 cursor-pointer text-slate-300">
              <input
                type="checkbox"
                checked={redactPii}
                onChange={(e) => setRedactPii(e.target.checked)}
                className="accent-sky-500"
              />
              <span>Redact tokens, passwords, private keys, and emails before LLM calls</span>
            </label>
            <div className="flex items-center gap-2 font-mono-tech">
              <span className="text-slate-400">Default Noise Cutoff:</span>
              <select
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className="px-2 py-1 rounded bg-[#131823] border border-[#242D40] text-sky-300"
              >
                <option value={0.5}>0.50</option>
                <option value={0.75}>0.75</option>
                <option value={0.9}>0.90</option>
              </select>
            </div>
          </div>

          {/* Optional External Threat Intel Keys (AbuseIPDB & VirusTotal) */}
          <div className="bg-[#090C11] border border-[#1C2333] rounded px-3.5 py-2.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div>
                <div className="font-semibold text-slate-200 text-xs">Threat Intel API Keys (Optional)</div>
                <div className="text-[10.5px] text-slate-500">
                  Behavioral C2 scoring works offline. Add AbuseIPDB / VirusTotal keys for external IP &amp; hash verification (24h cached, private IPs never queried).
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowIntelPanel((s) => !s)}
                className="px-2.5 py-1 rounded bg-[#131823] border border-[#242D40] hover:border-sky-500 font-mono-tech text-[11px] text-sky-300 shrink-0"
              >
                {showIntelPanel ? "Hide Keys" : "Configure Intel"}
              </button>
            </div>
            {showIntelPanel && (
              <div className="pt-2 border-t border-[#1C2333] space-y-2.5">
                <div className="flex items-center justify-between">
                  <label className="inline-flex items-center gap-2 cursor-pointer text-slate-300">
                    <input
                      type="checkbox"
                      checked={intelExternal}
                      onChange={(e) => setIntelExternal(e.target.checked)}
                      className="accent-sky-500"
                    />
                    <span>Enable external IP/hash queries on explicit analyst click</span>
                  </label>
                  {(intelConfig?.has_abuseipdb_key || intelConfig?.has_virustotal_key) && !clearIntelKeys && (
                    <button
                      type="button"
                      onClick={() => {
                        setClearIntelKeys(true);
                        setAbuseKey("");
                        setVtKey("");
                      }}
                      className="font-mono-tech text-[10px] text-red-400 hover:underline"
                    >
                      Clear Intel Keys
                    </button>
                  )}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div>
                    <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                      <span>AbuseIPDB API Key</span>
                      {intelConfig?.has_abuseipdb_key && !clearIntelKeys && (
                        <span className="text-emerald-400 font-mono-tech">{intelConfig.abuseipdb_preview}</span>
                      )}
                    </div>
                    <input
                      type="password"
                      value={abuseKey}
                      onChange={(e) => {
                        setAbuseKey(e.target.value);
                        setClearIntelKeys(false);
                      }}
                      placeholder={intelConfig?.has_abuseipdb_key ? "Saved (leave blank to keep)" : "Optional AbuseIPDB v2 key"}
                      className="w-full px-2.5 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                    />
                  </div>
                  <div>
                    <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400 mb-1">
                      <span>VirusTotal API Key</span>
                      {intelConfig?.has_virustotal_key && !clearIntelKeys && (
                        <span className="text-emerald-400 font-mono-tech">{intelConfig.virustotal_preview}</span>
                      )}
                    </div>
                    <input
                      type="password"
                      value={vtKey}
                      onChange={(e) => {
                        setVtKey(e.target.value);
                        setClearIntelKeys(false);
                      }}
                      placeholder={intelConfig?.has_virustotal_key ? "Saved (leave blank to keep)" : "Optional VT v3 key"}
                      className="w-full px-2.5 py-1.5 rounded bg-[#131823] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Feedback Area */}
          <div ref={feedbackRef} className="space-y-2">
          {testResult && (
            <div
              className={`px-3 py-2 rounded border font-mono-tech text-[11px] flex items-start gap-2 ${
                testResult.ok
                  ? "bg-emerald-950/30 border-emerald-700 text-emerald-300"
                  : "bg-red-950/30 border-red-800 text-red-300"
              }`}
            >
              {testResult.ok ? (
                <CheckCircle weight="duotone" className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <WarningOctagon weight="duotone" className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              )}
              <div className="space-y-0.5">
                <div>{testResult.detail}</div>
                {testResult.response_preview && (
                  <div className="text-slate-400">Sample JSON: {testResult.response_preview}</div>
                )}
              </div>
            </div>
          )}

          {statusMessage && (
            <div className="px-3 py-2 rounded border bg-sky-950/30 border-sky-800 font-mono-tech text-[11px] text-sky-200">
              {statusMessage}
            </div>
          )}

          {error && (
            <div className="px-3 py-2 rounded border bg-red-950/30 border-red-800 font-mono-tech text-[11px] text-red-300">
              {error}
            </div>
          )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-5 py-3.5 border-t border-[#1C2333] bg-[#0B0F16] flex flex-wrap items-center justify-between gap-2">
          {provider !== "heuristic" ? (
            <button
              type="button"
              onClick={handleTestConnection}
              disabled={testing}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#131823] border border-[#2A3852] hover:border-sky-500 text-slate-200 font-mono-tech text-xs disabled:opacity-50"
            >
              <PlugsConnected weight="duotone" className="w-3.5 h-3.5 text-sky-400" />
              {testing ? "Testing..." : "Test"}
            </button>
          ) : (
            <span className="font-mono-tech text-[11px] text-slate-500">
              Built-in deterministic engine (no network required)
            </span>
          )}

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleSaveOnly}
              disabled={saving || rescoring}
              className="px-3 py-1.5 rounded bg-[#162032] hover:bg-[#1E2B42] border border-[#2A3852] text-slate-200 text-xs font-semibold disabled:opacity-50"
            >
              {saving ? "Saving..." : "Save"}
            </button>
            {activeCaseId && (
              <button
                type="button"
                onClick={handleSaveAndRescore}
                disabled={saving || rescoring}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-sky-700 hover:bg-sky-600 text-white text-xs font-semibold disabled:opacity-50"
              >
                <Sparkle weight="duotone" className="w-3.5 h-3.5" />
                {rescoring ? "Re-scoring..." : `Re-score ${activeCaseId}`}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
