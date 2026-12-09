// The app's navigation, grouped by purpose. Shared by the sidebar and the
// command palette so the two can't drift apart.

import type { ReactNode } from "react";
import { FileText, LayoutDashboard, ListChecks, ListVideo, Laptop, Plug, ScrollText, Search, ShieldAlert } from "lucide-react";

import type { TeamMe } from "@/lib/api";

export interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  match: (p: string) => boolean;
}

export interface NavGroup {
  /** Shown above the group; omitted for the top-level items. */
  title?: string;
  items: NavItem[];
}

const exact = (to: string) => (p: string) => p === to;

/** Owners and admins of the selected organization. */
export function isAdmin(team: TeamMe): boolean {
  const role = team.orgs.find((o) => o.org_id === team.org)?.role;
  return role === "owner" || role === "admin";
}

/** Navigation grouped by purpose: what needs you, investigate, what agents can use, team. */
export function navGroups(team: TeamMe | null): NavGroup[] {
  const groups: NavGroup[] = [
    {
      items: [
        { to: "/", label: "Overview", icon: <LayoutDashboard />, match: exact("/") },
        { to: "/findings", label: "Findings", icon: <ShieldAlert />, match: exact("/findings") },
        // Local: requests from this computer. Team server: teammates'
        // requests, for owners and admins (C8b).
        ...(!team || isAdmin(team)
          ? [{ to: "/approvals", label: "Approvals", icon: <ListChecks />, match: exact("/approvals") }]
          : []),
      ],
    },
    {
      title: "Investigate",
      items: [
        {
          to: "/sessions",
          label: "Sessions",
          icon: <ListVideo />,
          match: (p) => p === "/sessions" || p.startsWith("/sessions/") || p.startsWith("/chain/"),
        },
        { to: "/search", label: "Search", icon: <Search />, match: exact("/search") },
        { to: "/files", label: "Files", icon: <FileText />, match: exact("/files") },
      ],
    },
    {
      title: "Inventory",
      items: [{ to: "/tools", label: "Tools & MCP servers", icon: <Plug />, match: exact("/tools") }],
    },
  ];
  if (team) {
    const items: NavItem[] = [{ to: "/devices", label: "Computers", icon: <Laptop />, match: exact("/devices") }];
    if (isAdmin(team)) items.push({ to: "/access-log", label: "Access log", icon: <ScrollText />, match: exact("/access-log") });
    groups.push({ title: "Team", items });
  }
  return groups;
}

