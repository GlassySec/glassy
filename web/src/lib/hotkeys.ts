import { useEffect, useRef } from "react";

/**
 * Single-key shortcuts (`j`, `k`, `N`, `/`, …). Ignored while typing in a
 * field or when a modifier other than Shift is held.
 */
export function useHotkeys(map: Record<string, (e: KeyboardEvent) => void>) {
  const ref = useRef(map);
  useEffect(() => {
    ref.current = map;
  });
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      const handler = ref.current[e.key];
      if (handler) {
        e.preventDefault();
        handler(e);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

/** True on Apple platforms, where shortcuts use ⌘ instead of Ctrl. */
export function isApplePlatform(nav: { platform?: string; userAgent?: string } | undefined = globalThis.navigator): boolean {
  if (!nav) return false;
  // `navigator.platform` is deprecated but still the most reliable signal; the user agent is the fallback.
  return /mac|iphone|ipad|ipod/i.test(nav.platform || nav.userAgent || "");
}

/** How to show a Ctrl/⌘ shortcut on this platform: "⌘K" on Apple platforms, "Ctrl K" elsewhere. */
export function modKey(key: string, nav?: { platform?: string; userAgent?: string }): string {
  return isApplePlatform(nav ?? globalThis.navigator) ? `⌘${key}` : `Ctrl ${key}`;
}
