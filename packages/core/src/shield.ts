/**
 * README shield generator (Phase 32). Pure, deterministic, no network.
 * Honest counts: green "0 lethal chains" only for a complete scan with
 * zero tier0/tier1/tier2 findings. Anything else shows its real count
 * and colour; incomplete scans never claim clean. Approval-unknown
 * capability is shown, never upgraded or hidden.
 */
export const SHIELD_CANONICAL = "https://github.com/omnilertlab/agent-killcam";
export interface ShieldCounts {
  tier0?: number; tier1?: number; tier2?: number;
  capable?: number; quarantine?: number;
  complete?: boolean; label?: string;
}
export interface ShieldSpec {
  label: string; message: string; color: string; status: string;
}
function n(v: number | undefined): number {
  return Number.isFinite(v) && (v as number) > 0 ? Math.floor(v as number) : 0;
}
export function shieldSpec(c: ShieldCounts): ShieldSpec {
  const label = "agent-killcam";
  const t0 = n(c.tier0), t1 = n(c.tier1), t2 = n(c.tier2);
  const cap = n(c.capable), q = n(c.quarantine);
  if (c.complete === false)
    return { label, message: "scan incomplete", color: "#6e7681", status: "incomplete" };
  if (t1 > 0) return { label, message: `${t1} lethal chain${t1 === 1 ? "" : "s"}`,
    color: "#b42318", status: "tier1" };
  if (t0 > 0) return { label, message: `${t0} tier-0 finding${t0 === 1 ? "" : "s"}`,
    color: "#bc4c00", status: "tier0" };
  if (t2 > 0) return { label, message: `${t2} mutable default${t2 === 1 ? "" : "s"}`,
    color: "#9e6a03", status: "tier2" };
  if (q > 0) return { label, message: `${q} quarantined`,
    color: "#6e7681", status: "quarantine" };
  if (cap > 0) return { label,
    message: `0 lethal chains · ${cap} approval-unknown`,
    color: "#0969da", status: "capable" };
  return { label, message: "0 lethal chains", color: "#1a7f37", status: "clean" };
}
export function escapeXml(s: string): string {
  return String(s).replace(/[<>&"']/g, (ch) =>
    ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&apos;" }[ch] as string))
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
}
/** Self-contained SVG: own dark label panel + coloured status panel,
 *  white text both sides, so it reads on GitHub light AND dark.
 *  No script, no external refs, no user text (label/message are
 *  generator-controlled; still XML-escaped). */
export function shieldSvg(c: ShieldCounts): string {
  const s = shieldSpec(c);
  const lw = Math.ceil(s.label.length * 6.6) + 18;
  const mw = Math.ceil(s.message.length * 6.6) + 18;
  const w = lw + mw;
  const title = escapeXml(`${s.label}: ${s.message}`);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${title}">` +
    `<title>${title}</title>` +
    `<rect width="${lw}" height="20" fill="#0b1220"/>` +
    `<rect x="${lw}" width="${mw}" height="20" fill="${s.color}"/>` +
    `<g fill="#ffffff" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">` +
    `<text x="${lw / 2}" y="14" text-anchor="middle">${escapeXml(s.label)}</text>` +
    `<text x="${lw + mw / 2}" y="14" text-anchor="middle">${escapeXml(s.message)}</text>` +
    `</g></svg>\n`;
}
/** shields.io endpoint JSON (for Action-published endpoint files). */
export function shieldEndpoint(c: ShieldCounts): object {
  const s = shieldSpec(c);
  return { schemaVersion: 1, label: s.label, message: s.message,
    color: s.color.replace("#", ""), cacheSeconds: 3600 };
}
/** Markdown snippet. Image is a repo-local generated SVG (commit it,
 *  regenerate in CI); link goes only to the canonical repo. Alt text
 *  carries the honest message. No other outbound link. */
export function shieldMarkdown(c: ShieldCounts,
  svgPath = "agent-killcam-shield.svg"): string {
  const s = shieldSpec(c);
  const safePath = /^[A-Za-z0-9._\/-]+$/.test(svgPath) && !svgPath.includes("..")
    ? svgPath : "agent-killcam-shield.svg";
  const alt = `${s.label}: ${s.message}`.replace(/[\[\]()]/g, "");
  return `[![${alt}](${safePath})](${SHIELD_CANONICAL})`;
}
export function countsFromFindings(findings: Array<{ tier: number }>): ShieldCounts {
  const c: Required<Omit<ShieldCounts, "label">> = {
    tier0: 0, tier1: 0, tier2: 0, capable: 0, quarantine: 0, complete: true };
  for (const f of findings) {
    if (f.tier === 0) c.tier0++;
    else if (f.tier === 1) c.tier1++;
    else if (f.tier === 2) c.tier2++;
    else if (f.tier === 3) c.capable++;
    else if (f.tier === 4) c.quarantine++;
  }
  return c;
}
