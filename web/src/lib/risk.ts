import type { Severity } from "@/lib/api";

/** Ring classes for risky timeline cards (the "glow"). */
export function riskRing(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "ring-2 ring-risk-critical/60 shadow-[0_0_24px_-6px] shadow-risk-critical/60";
    case "high":
      return "ring-2 ring-risk-high/60 shadow-[0_0_20px_-6px] shadow-risk-high/50";
    case "medium":
      return "ring-1 ring-risk-medium/60";
    case "low":
      return "ring-1 ring-risk-low/50";
    default:
      return "";
  }
}

const FRAMEWORK_LABEL: Record<string, string> = { SOC2: "SOC 2", "OWASP-ASI": "OWASP" };

/** "SOC2:CC8.1" → "SOC 2 CC8.1"; "SOC2:" → "SOC 2". */
export function controlLabel(ref: string): string {
  const i = ref.indexOf(":");
  if (i < 0) return ref;
  const fw = ref.slice(0, i);
  return `${FRAMEWORK_LABEL[fw] ?? fw} ${ref.slice(i + 1)}`.trim();
}
