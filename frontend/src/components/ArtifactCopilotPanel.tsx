import { useEffect, useRef, useState } from "react";
import { Sparkle, PaperPlaneRight, CircleNotch, X, ArrowClockwise } from "@phosphor-icons/react";
import { apiFetch } from "../utils/api";

interface Props {
  caseId: string;
  onClose: () => void;
}

interface ChatMsg {
  role: "user" | "assistant";
  text: string;
  citations?: string[];
  engine?: string;
  isError?: boolean;
  retryQuestion?: string;
  fallbackReason?: string | null;
  guardrailTriggered?: boolean;
}

const DEFAULT_PROMPTS = [
  "Summarize the attack chain and dropped payload.",
  "Which IOCs should I block first vs benign noise?",
  "What host/network logs should I hunt next?",
];

export function ArtifactCopilotPanel({ caseId, onClose }: Props) {
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [suggestions, setSuggestions] = useState<string[]>(DEFAULT_PROMPTS);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, busy]);

  async function ask(q: string) {
    const clean = q.trim().slice(0, 600);
    if (!clean || busy) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setMessages((prev) => [...prev, { role: "user", text: clean }]);
    setInput("");
    setBusy(true);
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(caseId)}/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: clean }),
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setMessages((prev) => [
          ...prev,
          {
            role: "assistant",
            text: typeof d.detail === "string" ? d.detail : `Request failed (${res.status})`,
            isError: true,
            retryQuestion: clean,
          },
        ]);
        return;
      }
      const d = await res.json();
      if (controller.signal.aborted) return;
      if (Array.isArray(d.suggested_questions) && d.suggested_questions.length > 0) {
        setSuggestions(d.suggested_questions.slice(0, 4).map(String));
      }
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          text: String(d.answer || "No answer returned."),
          citations: Array.isArray(d.citations) ? d.citations.map(String) : [],
          engine: String(d.engine || "heuristic"),
          fallbackReason: d.degraded && d.fallback_reason ? String(d.fallback_reason) : null,
          guardrailTriggered: Boolean(d.guardrail_triggered),
        },
      ]);
    } catch (err) {
      if (controller.signal.aborted) return;
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          text: err instanceof Error ? err.message : "Copilot request failed.",
          isError: true,
          retryQuestion: clean,
        },
      ]);
    } finally {
      if (!controller.signal.aborted) {
        setBusy(false);
      }
    }
  }

  return (
    <aside className="w-[340px] max-w-[40vw] shrink-0 border-l border-white/[0.08] bg-[#0C1018] flex flex-col h-full">
      <div className="px-3.5 py-2.5 border-b border-white/[0.08] flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-violet-200">
          <Sparkle weight="duotone" className="w-4 h-4 text-violet-400" />
          <span>Artifact AI Copilot</span>
        </div>
        <button onClick={onClose} className="text-slate-400 hover:text-slate-100 p-1 rounded hover:bg-white/[0.06]" aria-label="Close Copilot">
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
      <div ref={scrollRef} className="flex-1 overflow-y-auto p-3 space-y-2.5 text-[11.5px]">
        {messages.length === 0 && (
          <div className="space-y-2">
            <div className="text-[11px] text-slate-400">
              Ask evidence-grounded questions about <span className="font-mono-tech text-sky-300">{caseId}</span>. Citations and IOCs are verified against extracted artifacts.
            </div>
            <div className="space-y-1.5">
              {suggestions.map((p) => (
                <button
                  key={p}
                  onClick={() => ask(p)}
                  className="w-full text-left px-2.5 py-1.5 rounded bg-[#131823] border border-white/[0.08] hover:border-violet-500/60 text-slate-300 text-[10.5px]"
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        )}
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`rounded-lg px-3 py-2 space-y-1.5 whitespace-pre-wrap ${
              m.role === "user"
                ? "bg-sky-950/50 border border-sky-800/50 text-sky-100 ml-5"
                : m.isError
                ? "bg-red-950/40 border border-red-800/60 text-red-200 mr-2"
                : "bg-[#131823] border border-white/[0.07] text-slate-200 mr-2"
            }`}
          >
            <div className="break-words [overflow-wrap:anywhere]">{m.text}</div>
            {m.isError && m.retryQuestion && (
              <button
                onClick={() => ask(m.retryQuestion!)}
                disabled={busy}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-900/40 border border-red-700/60 hover:border-red-400 text-[10px] text-red-100 disabled:opacity-40"
              >
                <ArrowClockwise className="w-3 h-3" />
                <span>Retry</span>
              </button>
            )}
            {m.role === "assistant" && !m.isError && (m.citations?.length || 0) > 0 && (
              <div className="flex flex-wrap gap-1 pt-1 border-t border-white/[0.06]">
                {m.citations!.map((c, ci) => (
                  <span key={`${c}-${ci}`} className="px-1.5 py-0.5 rounded bg-violet-950/60 border border-violet-700/50 font-mono-tech text-[9.5px] text-violet-200 break-all">
                    {c}
                  </span>
                ))}
              </div>
            )}
            {!m.isError && m.engine && (
              <div className="flex flex-wrap items-center gap-1.5 text-[9.5px] font-mono-tech text-slate-500">
                <span>{m.engine}</span>
                {m.fallbackReason && (
                  <span className="text-amber-400/90">fallback: {m.fallbackReason}</span>
                )}
                {m.guardrailTriggered && (
                  <span className="text-amber-300/90">unverified IOC omitted</span>
                )}
              </div>
            )}
          </div>
        ))}
        {busy && (
          <div className="flex items-center gap-1.5 text-[11px] text-violet-300 px-2">
            <CircleNotch className="w-3.5 h-3.5 animate-spin" />
            <span>Analyzing verified evidence...</span>
          </div>
        )}
      </div>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="p-2.5 border-t border-white/[0.08] space-y-1"
      >
        <div className="flex gap-1.5">
          <input
            value={input}
            maxLength={600}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about IOCs, behavior, hunting..."
            className="flex-1 min-w-0 px-2.5 py-1.5 rounded bg-[#090C11] border border-white/[0.1] text-xs text-slate-100 focus:outline-none focus:border-violet-500"
          />
          <button
            type="submit"
            disabled={busy || !input.trim()}
            className="px-2.5 py-1.5 rounded bg-violet-700 hover:bg-violet-600 text-white disabled:opacity-40"
            aria-label="Send"
          >
            <PaperPlaneRight className="w-3.5 h-3.5" />
          </button>
        </div>
        {input.length >= 450 && (
          <div className="text-right text-[9.5px] font-mono-tech text-slate-500">{input.length}/600</div>
        )}
      </form>
    </aside>
  );
}
