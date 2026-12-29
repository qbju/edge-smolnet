export interface Target {
  url: URL;
  /** Hostname without IPv6 brackets, ready for a socket. */
  host: string;
  port: number;
  isIP: boolean;
}

export function target(input: string | URL, scheme: string, defaultPort: number): Target {
  const url = new URL(String(input));
  if (url.protocol !== scheme + ":") throw new TypeError(`expected a ${scheme}:// URL, got ${url.protocol}`);
  if (!url.hostname) throw new TypeError(`no host in ${url}`);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const isIP = /^[\d.]+$/.test(host) || host.includes(":");
  return { url, host, port: url.port ? Number(url.port) : defaultPort, isIP };
}
