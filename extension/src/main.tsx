import React, { useState, useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { detect } from './detect';
import { maskWithVault, restoreTokensInNode } from './vault';
import { sanitizeFile } from './sanitizer';
import { IncidentPayload, PlanTier, PolicyMode, PolicyRule } from './types';

const API_URL = 'http://127.0.0';
const processedInputs = new WeakSet<HTMLInputElement>();

async function getConfig(): Promise<{ plan: PlanTier; policies: PolicyRule[] }> {
  const res = await chrome.storage.local.get(['plan', 'policies']);
  return {
    plan: res.plan || 'free',
    policies: res.policies || [],
  };
}

function resolveMode(threatTypes: string[], policies: PolicyRule[]): PolicyMode {
  let effective: PolicyMode = 'redact';
  for (const t of threatTypes) {
    const rule = policies.find((p) => t.toLowerCase().includes(p.pattern_type.toLowerCase()));
    if (rule?.mode === 'block') return 'block';
    if (rule?.mode === 'audit' && effective !== 'redact') effective = 'audit';
  }
  return effective;
}

function sendTelemetry(payload: IncidentPayload) {
  window.dispatchEvent(new CustomEvent('phylax:toast', { detail: payload }));
  fetch(`${API_URL}/incidents`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  }).catch(() => {});
}

// 1. Capture-Phase Paste Interception (Text + Clipboard Screenshots)
document.addEventListener(
  'paste',
  async (e: ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;

    // A. Clipboard Image Paste (Ctrl+V Screenshot)
    for (const item of items) {
      if (item.type.startsWith('image/')) {
        const rawFile = item.getAsFile();
        if (!rawFile) return;

        e.preventDefault();
        e.stopImmediatePropagation();
        window.dispatchEvent(new CustomEvent('phylax:scanning', { detail: true }));

        const { plan } = await getConfig();
        const { cleanFile, threats, latencyMs } = await sanitizeFile(rawFile, plan);
        window.dispatchEvent(new CustomEvent('phylax:scanning', { detail: false }));

        const dt = new DataTransfer();
        dt.items.add(cleanFile);
        const syntheticPaste = new ClipboardEvent('paste', {
          bubbles: true,
          cancelable: true,
          clipboardData: dt,
        });
        e.target?.dispatchEvent(syntheticPaste);

        sendTelemetry({
          domain: window.location.hostname || 'local-sandbox',
          threat_types: threats,
          action_taken: threats.some((t) => t.startsWith('ocr_')) ? 'OCR_BLURRED' : 'SANITIZED_FILE',
          latency_ms: latencyMs,
        });
        return;
      }
    }

    // B. Text Paste Interception
    const text = e.clipboardData?.getData('text/plain');
    if (!text) return;

    const t0 = performance.now();
    const hits = detect(text);
    if (hits.length === 0) return;

    const { plan, policies } = await getConfig();
    const threatTypes = [...new Set(hits.map((h) => h.type))];
    const mode = resolveMode(threatTypes, policies);

    if (mode === 'audit') {
      sendTelemetry({ domain: location.hostname, threat_types: threatTypes, action_taken: 'AUDITED', latency_ms: Math.round(performance.now() - t0) });
      return;
    }

    e.preventDefault();
    e.stopImmediatePropagation();

    if (mode === 'block') {
      window.dispatchEvent(new CustomEvent('phylax:block', { detail: { threatTypes, originalText: text, target: e.target } }));
      sendTelemetry({ domain: location.hostname, threat_types: threatTypes, action_taken: 'BLOCKED', latency_ms: Math.round(performance.now() - t0) });
      return;
    }

    const { maskedText } = await maskWithVault(text, hits, plan);
    document.execCommand('insertText', false, maskedText);
    sendTelemetry({
      domain: location.hostname || 'local-sandbox',
      threat_types: threatTypes,
      action_taken: 'REDACTED',
      latency_ms: Math.round(performance.now() - t0),
    });
  },
  { capture: true }
);

// 2. Capture-Phase Enter Key Interception (Typed Secrets before Submit)
document.addEventListener(
  'keydown',
  async (e: KeyboardEvent) => {
    if (e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
    const el = e.target as HTMLElement;
    if (!el || (!el.isContentEditable && el.tagName !== 'TEXTAREA')) return;

    const rawText = el.tagName === 'TEXTAREA' ? (el as HTMLTextAreaElement).value : el.innerText;
    if (!rawText.trim()) return;

    const t0 = performance.now();
    const hits = detect(rawText);
    if (hits.length === 0) return;

    e.preventDefault();
    e.stopImmediatePropagation();

    const { plan, policies } = await getConfig();
    const threatTypes = [...new Set(hits.map((h) => h.type))];
    const mode = resolveMode(threatTypes, policies);

    if (mode === 'block') {
      window.dispatchEvent(new CustomEvent('phylax:block', { detail: { threatTypes, originalText: rawText, target: el } }));
      sendTelemetry({ domain: location.hostname, threat_types: threatTypes, action_taken: 'BLOCKED', latency_ms: Math.round(performance.now() - t0) });
      return;
    }

    const { maskedText } = await maskWithVault(rawText, hits, plan);

    if (el.tagName === 'TEXTAREA') {
      (el as HTMLTextAreaElement).value = maskedText;
      el.dispatchEvent(new Event('input', { bubbles: true }));
    } else {
      const sel = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(el);
      sel?.removeAllRanges();
      sel?.addRange(range);
      document.execCommand('insertText', false, maskedText);
    }

    sendTelemetry({
      domain: location.hostname || 'local-sandbox',
      threat_types: threatTypes,
      action_taken: 'REDACTED',
      latency_ms: Math.round(performance.now() - t0),
    });

    // Trigger host site's Send button after editor state updates
    setTimeout(() => {
      const sendBtn = document.querySelector<HTMLButtonElement>(
        '[data-testid="send-button"], button[aria-label*="Send"], #send-btn'
      );
      sendBtn?.click();
    }, 30);
  },
  { capture: true }
);

// 3. Capture-Phase File Picker (<input type="file">) & Drag-and-Drop
document.addEventListener(
  'change',
  async (e: Event) => {
    const input = e.target as HTMLInputElement;
    if (!input || input.tagName !== 'INPUT' || input.type !== 'file' || !input.files?.length) return;
    if (processedInputs.has(input)) {
      processedInputs.delete(input);
      return;
    }

    e.stopImmediatePropagation();
    window.dispatchEvent(new CustomEvent('phylax:scanning', { detail: true }));

    const { plan } = await getConfig();
    const dt = new DataTransfer();
    const allThreats: string[] = [];
    let totalLatency = 0;

    for (const file of Array.from(input.files)) {
      const res = await sanitizeFile(file, plan);
      dt.items.add(res.cleanFile);
      allThreats.push(...res.threats);
      totalLatency += res.latencyMs;
    }

    window.dispatchEvent(new CustomEvent('phylax:scanning', { detail: false }));
    processedInputs.add(input);
    input.files = dt.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));

    if (allThreats.length > 0) {
      sendTelemetry({
        domain: location.hostname || 'local-sandbox',
        threat_types: [...new Set(allThreats)],
        action_taken: 'SANITIZED_FILE',
        latency_ms: totalLatency,
      });
    }
  },
  { capture: true }
);

// 4. MutationObserver + TreeWalker to Restore {{SECRET_n}} in AI Replies
const observer = new MutationObserver((mutations) => {
  for (const m of mutations) {
    m.addedNodes.forEach((node) => {
      if (node.nodeType === Node.ELEMENT_NODE) {
        restoreTokensInNode(node);
      }
    });
  }
});

// 5. QuillBot-Style Floating Shield Pill, Toast & Block Modal (Shadow DOM)
function PhylaxOverlay() {
  const [toast, setToast] = useState<IncidentPayload | null>(null);
  const [blockModal, setBlockModal] = useState<{ threatTypes: string[]; originalText: string; target: HTMLElement } | null>(null);
  const [scanning, setScanning] = useState(false);
  const [blockedCount, setBlockedCount] = useState(0);

  useEffect(() => {
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<IncidentPayload>).detail;
      setBlockedCount((c) => c + detail.threat_types.length);
      setToast(detail);
      setTimeout(() => setToast(null), 4500);
    };
    const onBlock = (e: Event) => setBlockModal((e as CustomEvent).detail);
    const onScan = (e: Event) => setScanning((e as CustomEvent<boolean>).detail);

    window.addEventListener('phylax:toast', onToast);
    window.addEventListener('phylax:block', onBlock);
    window.addEventListener('phylax:scanning', onScan);
    return () => {
      window.removeEventListener('phylax:toast', onToast);
      window.removeEventListener('phylax:block', onBlock);
      window.removeEventListener('phylax:scanning', onScan);
    };
  }, []);

  const handleBypass = () => {
    if (!blockModal) return;
    document.execCommand('insertText', false, blockModal.originalText);
    setBlockModal(null);
  };

  return (
    <div style={{ position: 'fixed', bottom: '20px', right: '20px', zIndex: 2147483647, fontFamily: 'Inter, system-ui, sans-serif' }}>
      {/* Block Policy Dialog */}
      {blockModal && (
        <div style={{
          marginBottom: '12px', width: '320px', background: '#111827', color: '#F8FAFC',
          border: '1px solid #EF4444', borderRadius: '12px', padding: '14px', boxShadow: '0 20px 35px rgba(0,0,0,0.5)'
        }}>
          <div style={{ fontWeight: 700, color: '#F87171', fontSize: '13px' }}>🚫 Blocked by Phylax Policy</div>
          <p style={{ fontSize: '12px', color: '#CBD5E1', margin: '6px 0 10px' }}>
            Restricted data detected: <strong>{blockModal.threatTypes.join(', ')}</strong>
<div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
<button onClick={() => setBlockModal(null)} style={{ background: '#10B981', color: '#052E16', border: 'none', padding: '5px 10px', borderRadius: '6px', fontWeight: 700, fontSize: '11px', cursor: 'pointer' }}>
Keep Safe

<button onClick={handleBypass} style={{ background: 'transparent', color: '#94A3B8', border: '1px solid #334155', padding: '5px 10px', borderRadius: '6px', fontSize: '11px', cursor: 'pointer' }}>
Bypass Once



)}
{/* Non-Blocking Micro-Toast */}
{toast && !blockModal && (
<div style={{
marginBottom: '10px', background: '#111827', color: '#F8FAFC',
border: '1px solid #10B981', borderRadius: '10px', padding: '10px 14px',
boxShadow: '0 10px 25px rgba(0,0,0,0.35)', fontSize: '12px'
}}>
<div style={{ fontWeight: 700, color: '#34D399' }}>
🛡️ Phylax {toast.action_taken} ({toast.latency_ms}ms)

<div style={{ color: '#CBD5E1', marginTop: '3px', fontFamily: 'monospace' }}>
{toast.threat_types.join(' • ')}


)}
{/* Persistent QuillBot-Style Floating Pill */}
<div style={{
display: 'flex', alignItems: 'center', gap: '8px',
background: '#090D16', color: '#F8FAFC', padding: '8px 14px',
borderRadius: '999px', border: '1px solid #1F2937',
boxShadow: '0 8px 20px rgba(0,0,0,0.35)', fontSize: '12px', fontWeight: 600
}}>
<span style={{ width: '8px', height: '8px', borderRadius: '50%', background: scanning ? '#F59E0B' : '#10B981' }} />
🛡️ Phylax
<span style={{ background: '#111827', color: '#34D399', padding: '2px 8px', borderRadius: '999px', fontFamily: 'monospace', fontSize: '11px' }}>
{scanning ? 'Scanning...' : blockedCount > 0 ? `${blockedCount} Protected` : 'Active'}



);
}
window.addEventListener('DOMContentLoaded', () => {
observer.observe(document.body, { childList: true, subtree: true });
const host = document.createElement('div');
host.id = 'phylax-shadow-host';
document.body.appendChild(host);
createRoot(host.attachShadow({ mode: 'open' })).render();
});