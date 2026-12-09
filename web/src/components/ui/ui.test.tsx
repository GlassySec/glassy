import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it } from "vitest";

import { InfoTip } from "@/components/ui/InfoTip";
import { Switch } from "@/components/ui/Switch";
import { GLOSSARY } from "@/lib/glossary";

describe("InfoTip", () => {
  it("explains a term on keyboard focus and closes with Escape", async () => {
    render(<InfoTip term="mcp-server" label="What is an MCP server?" />);
    expect(screen.queryByRole("tooltip")).toBeNull();
    await userEvent.tab();
    const button = screen.getByRole("button", { name: "What is an MCP server?" });
    expect(button).toHaveFocus();
    expect(screen.getByRole("tooltip")).toHaveTextContent(GLOSSARY["mcp-server"]);
    expect(button).toHaveAccessibleDescription(GLOSSARY["mcp-server"]);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("tooltip")).toBeNull();
  });
});

describe("Switch", () => {
  function Harness() {
    const [on, setOn] = useState(true);
    return <Switch checked={on} onChange={setOn} label="Show only risky steps" />;
  }

  it("is a labeled switch that toggles with the keyboard", async () => {
    render(<Harness />);
    const sw = screen.getByRole("switch", { name: "Show only risky steps" });
    expect(sw).toHaveAttribute("aria-checked", "true");
    sw.focus();
    await userEvent.keyboard(" ");
    expect(sw).toHaveAttribute("aria-checked", "false");
  });
});
