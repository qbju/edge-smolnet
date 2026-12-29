export type GemtextLine =
  | { type: "text"; text: string }
  | { type: "link"; url: string; label: string }
  /** Spartan `=:` input prompt. */
  | { type: "prompt"; url: string; label: string }
  | { type: "heading"; level: 1 | 2 | 3; text: string }
  | { type: "list"; text: string }
  | { type: "quote"; text: string }
  | { type: "pre"; alt: string; text: string };

/**
 * Parses gemtext (also Spartan pages and Nex directory listings).
 * Link URLs are resolved against `base` when it is given.
 */
export function parseGemtext(text: string, base?: string): GemtextLine[] {
  const out: GemtextLine[] = [];
  const lines = text.split("\n");
  const resolve = (u: string) => {
    if (!base) return u;
    try {
      return new URL(u, base).toString();
    } catch {
      return u;
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i].replace(/\r$/, "");
    if (ln.startsWith("```")) {
      const alt = ln.slice(3).trim();
      const body: string[] = [];
      while (++i < lines.length && !lines[i].startsWith("```")) body.push(lines[i].replace(/\r$/, ""));
      out.push({ type: "pre", alt, text: body.join("\n") });
    } else if (ln.startsWith("=>") || ln.startsWith("=:")) {
      const rest = ln.slice(2).trim();
      const m = /^(\S+)(?:\s+(.*))?$/.exec(rest);
      if (!m) {
        out.push({ type: "text", text: ln });
        continue;
      }
      out.push({ type: ln[1] === ">" ? "link" : "prompt", url: resolve(m[1]), label: (m[2] ?? "").trim() });
    } else if (ln.startsWith("#")) {
      const m = /^(#{1,3})\s*(.*)$/.exec(ln)!;
      out.push({ type: "heading", level: m[1].length as 1 | 2 | 3, text: m[2] });
    } else if (ln.startsWith("* ")) out.push({ type: "list", text: ln.slice(2) });
    else if (ln.startsWith(">")) out.push({ type: "quote", text: ln.slice(1).trimStart() });
    else out.push({ type: "text", text: ln });
  }
  return out;
}
