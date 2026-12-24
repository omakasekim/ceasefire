export interface AttackDefenseEvent {
  phase: string;
  offenseVector: string;
  defenseMechanism: string;
  status: "INTERCEPTED" | "BLOCKED" | "QUARANTINED" | "MITIGATED" | "BREACHED";
  details: string;
}

const MAX_COLUMN = 44;

/**
 * Renders attack and defense results as a table whose columns fit their content.
 */
export function renderAttackDefenseMatrix(events: AttackDefenseEvent[]): string {
  const rows = [
    ["Attack Phase", "Red Team Attack Vector", "Blue Team Defense", "Status"],
    ...events.map((ev) => [ev.phase, ev.offenseVector, ev.defenseMechanism, ev.status]),
  ].map((row) => row.map(shorten));
  const widths = rows[0].map((_, column) => Math.max(...rows.map((row) => row[column].length)));
  const rule = (left: string, middle: string, right: string) =>
    left + widths.map((w) => "─".repeat(w + 2)).join(middle) + right;
  const line = (row: string[]) => `│ ${row.map((cell, i) => cell.padEnd(widths[i])).join(" │ ")} │`;

  return [
    "CEASEFIRE ATTACK AND DEFENSE SELF-TEST",
    rule("┌", "┬", "┐"),
    line(rows[0]),
    rule("├", "┼", "┤"),
    ...rows.slice(1).map(line),
    rule("└", "┴", "┘"),
  ].join("\n");
}

function shorten(text: string): string {
  return text.length > MAX_COLUMN ? `${text.slice(0, MAX_COLUMN - 3)}...` : text;
}
