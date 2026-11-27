import { Detection, PlanTier } from './types';

export async function maskWithVault(
  text: string,
  detections: Detection[],
  plan: PlanTier
): Promise<{ maskedText: string; tokensCreated: number }> {
  if (detections.length === 0) return { maskedText: text, tokensCreated: 0 };

  const stored = await chrome.storage.session.get(['phylaxVault', 'phylaxCounter']);
  const vault: Record<string, string> = stored.phylaxVault || {};
  let counter: number = stored.phylaxCounter || 1;

  // Reverse lookup so identical secrets reuse the same token
  const reverseMap = new Map<string, string>();
  Object.entries(vault).forEach(([idx, val]) => reverseMap.set(val, idx));

  let result = '';
  let cursor = 0;

  for (const d of detections) {
    result += text.slice(cursor, d.start);

    if (plan === 'free') {
      result += `[REDACTED_${d.type.toUpperCase()}]`;
    } else {
      let tokenIdx = reverseMap.get(d.value);
      if (!tokenIdx) {
        tokenIdx = String(counter++);
        vault[tokenIdx] = d.value;
        reverseMap.set(d.value, tokenIdx);
      }
      result += `{{SECRET_${tokenIdx}}}`;
    }
    cursor = d.end;
  }
  result += text.slice(cursor);

  if (plan !== 'free') {
    await chrome.storage.session.set({ phylaxVault: vault, phylaxCounter: counter });
  }

  return { maskedText: result, tokensCreated: detections.length };
}

export async function restoreTokensInNode(rootNode: Node): Promise<number> {
  const { phylaxVault } = await chrome.storage.session.get(['phylaxVault']);
  if (!phylaxVault || Object.keys(phylaxVault).length === 0) return 0;

  const walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_TEXT);
  let restoredCount = 0;
  let current: Node | null;

  while ((current = walker.nextNode())) {
    const val = current.nodeValue;
    if (!val || !val.includes('{{SECRET_')) continue;

    const updated = val.replace(/\{\{SECRET_(\d+)\}\}/g, (full, idx) => {
      if (phylaxVault[idx]) {
        restoredCount++;
        return phylaxVault[idx];
      }
      return full;
    });

    if (updated !== val) {
      current.nodeValue = updated;
    }
  }
  return restoredCount;
}
