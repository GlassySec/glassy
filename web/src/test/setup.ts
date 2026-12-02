import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(() => {
  cleanup();
  document.documentElement.classList.remove("dark");
  window.localStorage.clear();
});

// jsdom has no matchMedia.
if (!window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) as MediaQueryList;
}

// jsdom has no ResizeObserver (used by the virtualizer); layout isn't real
// there anyway, so a no-op is enough. Components pass `initialRect`.
if (!("ResizeObserver" in window)) {
  class NoopResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  (window as unknown as { ResizeObserver: unknown }).ResizeObserver = NoopResizeObserver;
}

// jsdom does no layout, so every element measures 0×0 and the virtualizers
// (which read clientWidth/clientHeight for the viewport and offsetHeight for
// rows) would render nothing. Fake a simple layout: scroll containers
// (role=list or feed) are a 2000px viewport; everything else is a 40px row.
function fakeHeight(el: HTMLElement): number {
  const role = el.getAttribute("role");
  return role === "list" || role === "feed" ? 2000 : 40;
}
for (const [prop, get] of [
  ["clientHeight", fakeHeight],
  ["offsetHeight", fakeHeight],
  ["clientWidth", () => 1000],
  ["offsetWidth", () => 1000],
] as const) {
  Object.defineProperty(HTMLElement.prototype, prop, {
    configurable: true,
    get(this: HTMLElement) {
      return get(this);
    },
  });
}
