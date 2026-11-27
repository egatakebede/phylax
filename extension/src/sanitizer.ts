import { detect } from './detect';
import { maskWithVault } from './vault';
import { PlanTier } from './types';

export async function sanitizeFile(
  file: File,
  plan: PlanTier
): Promise<{ cleanFile: File; threats: string[]; latencyMs: number }> {
  const t0 = performance.now();

  // 1. Text & Source Code Files (.env, .json, .csv, .log, .txt, .php, .py, .js, .ts)
  if (file.type.startsWith('text/') || /\.(env|json|csv|log|txt|sql|yml|yaml|php|py|js|ts|jsx|tsx)$/i.test(file.name)) {
    const rawText = await file.text();
    const detections = detect(rawText);
    if (detections.length === 0) {
      return { cleanFile: file, threats: [], latencyMs: Math.round(performance.now() - t0) };
    }
    const { maskedText } = await maskWithVault(rawText, detections, plan);
    const cleanFile = new File([maskedText], file.name, { type: file.type || 'text/plain' });
    return {
      cleanFile,
      threats: [...new Set(detections.map((d) => d.type))],
      latencyMs: Math.round(performance.now() - t0),
    };
  }

  // 2. Image Files (Strip EXIF/GPS + Pro OCR Blur)
  if (file.type.startsWith('image/')) {
    const bmp = await createImageBitmap(file, { imageOrientation: 'from-image' });
    const scale = Math.min(1, 1200 / bmp.width);
    const width = Math.round(bmp.width * scale);
    const height = Math.round(bmp.height * scale);

    const canvas = new OffscreenCanvas(width, height);
    const ctx = canvas.getContext('2d')!;
    ctx.drawImage(bmp, 0, 0, width, height); // Strips 100% of EXIF & GPS metadata

    const threats = ['exif_gps_stripped'];

    // Pro Plan: Send DataURL to Offscreen OCR Worker (CSP-Safe)
    if (plan !== 'free') {
      const tmpBlob = await canvas.convertToBlob({ type: 'image/png' });
      const dataUrl = await blobToDataUrl(tmpBlob);

      try {
        const ocrResult: { boxes: Array<{ x0: number; y0: number; x1: number; y1: number; type: string }> } =
          await chrome.runtime.sendMessage({ type: 'RUN_OCR', dataUrl });

        if (ocrResult?.boxes?.length) {
          ctx.fillStyle = '#090D16';
          for (const b of ocrResult.boxes) {
            ctx.fillRect(b.x0 - 4, b.y0 - 4, b.x1 - b.x0 + 8, b.y1 - b.y0 + 8);
            threats.push(`ocr_${b.type}`);
          }
        }
      } catch {
        // Fallback: EXIF strip still succeeds even if OCR times out
      }
    }

    const cleanBlob = await canvas.convertToBlob({ type: 'image/jpeg', quality: 0.92 });
    const safeName = file.name.replace(/\.[^.]+$/, '') + '.jpg';
    const cleanFile = new File([cleanBlob], safeName, { type: 'image/jpeg' });

    return {
      cleanFile,
      threats: [...new Set(threats)],
      latencyMs: Math.round(performance.now() - t0),
    };
  }

  return { cleanFile: file, threats: [], latencyMs: Math.round(performance.now() - t0) };
}

function blobToDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve(reader.result as string);
    reader.readAsDataURL(blob);
  });
}
