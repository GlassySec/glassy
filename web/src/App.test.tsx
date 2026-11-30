import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { App } from "@/App";

describe("App shell", () => {
  it("shows an empty state that says what to do next", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: /no sessions recorded yet/i })).toBeInTheDocument();
    expect(screen.getByText("blackbox demo")).toBeInTheDocument();
  });

  it("toggles dark mode and remembers it", async () => {
    render(<App />);
    expect(document.documentElement).not.toHaveClass("dark");
    await userEvent.click(screen.getByRole("button", { name: /switch to dark mode/i }));
    expect(document.documentElement).toHaveClass("dark");
    expect(window.localStorage.getItem("blackbox.theme")).toBe("dark");
    expect(screen.getByRole("button", { name: /switch to light mode/i })).toBeInTheDocument();
  });
});
