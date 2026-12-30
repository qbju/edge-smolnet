import { parseGemtext } from "./gemtext.js";

export interface FeedEntry {
  /** Absolute URL of the entry. */
  url: string;
  title: string;
  /** "YYYY-MM-DD" for gemsub entries; the Atom `updated`/`published` value (ISO 8601) for Atom. */
  date: string;
  /** Atom only: the entry's summary, when it has one. */
  summary?: string;
}

export interface Feed {
  /** The page's first level-1 heading (gemsub) or the feed's `<title>` (Atom). */
  title: string;
  /** Second-level heading right after the title (gemsub) or `<subtitle>` (Atom). */
  subtitle?: string;
  format: "gemsub" | "atom";
  /** Newest first. */
  entries: FeedEntry[];
}

const DATE = /^(\d{4}-\d{2}-\d{2})(?:\s*[-–—:|]?\s*)(.*)$/;

/**
 * Parses a Gemini subscription page (gemsub: link lines whose label starts with YYYY-MM-DD) or an Atom feed.
 * The format is detected from the text (or from `mime`, e.g. "application/atom+xml").
 * `base` resolves relative links.
 */
export function parseGemfeed(text: string, base: string, mime = ""): Feed {
  const atom = /atom|xml/i.test(mime) || /^\s*(<\?xml|<feed[\s>])/i.test(text);
  return atom ? parseAtom(text, base) : parseGemsub(text, base);
}

function parseGemsub(text: string, base: string): Feed {
  let title = "";
  let subtitle: string | undefined;
  let afterTitle = false;
  const entries: FeedEntry[] = [];
  for (const l of parseGemtext(text, base)) {
    if (l.type === "heading") {
      if (l.level === 1 && !title) {
        title = l.text.trim();
        afterTitle = true;
        continue;
      }
      if (l.level === 2 && afterTitle && subtitle === undefined) subtitle = l.text.trim();
    } else if (l.type === "link") {
      const m = DATE.exec(l.label.trim());
      if (m) entries.push({ url: l.url, date: m[1], title: m[2].trim() || l.url });
    }
    if (l.type !== "text" || l.text.trim()) afterTitle = false;
  }
  entries.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
  return { title, subtitle, format: "gemsub", entries };
}

const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };

function unxml(s: string): string {
  const cdata = /^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/.exec(s);
  if (cdata) return cdata[1];
  return s
    .replace(/<[^>]+>/g, "")
    .replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e: string) =>
      e[0] === "#" ? String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : (ENT[e] ?? m),
    )
    .trim();
}

function tag(xml: string, name: string): string | undefined {
  const m = new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, "i").exec(xml);
  return m ? unxml(m[1]) : undefined;
}

function link(xml: string): string | undefined {
  const links = [...xml.matchAll(/<link\b([^>]*)\/?>/gi)].map((m) => m[1]);
  const attr = (a: string, n: string) => new RegExp(`\\b${n}\\s*=\\s*("([^"]*)"|'([^']*)')`, "i").exec(a);
  const pick = links.find((a) => { const r = attr(a, "rel"); return !r || (r[2] ?? r[3]) === "alternate"; }) ?? links[0];
  if (!pick) return undefined;
  const h = attr(pick, "href");
  return h ? unxml(h[2] ?? h[3]) : undefined;
}

function parseAtom(xml: string, base: string): Feed {
  const head = xml.split(/<entry[\s>]/i)[0];
  const entries: FeedEntry[] = [];
  for (const m of xml.matchAll(/<entry[\s>]([\s\S]*?)<\/entry>/gi)) {
    const e = m[1];
    const href = link(e) ?? tag(e, "id") ?? "";
    let url = href;
    try {
      url = new URL(href, base).toString();
    } catch {
      /* keep */
    }
    entries.push({
      url,
      title: tag(e, "title") || url,
      date: tag(e, "updated") ?? tag(e, "published") ?? "",
      summary: tag(e, "summary") ?? undefined,
    });
  }
  entries.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
  return { title: tag(head, "title") ?? "", subtitle: tag(head, "subtitle"), format: "atom", entries };
}
