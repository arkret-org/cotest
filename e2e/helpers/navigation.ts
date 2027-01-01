// The router may preserve percent encoding or render the decoded Realm ID.
// Match a Realm and, when present, one complete standalone Chat ID.
export function matchesRealmChatRoute(url: URL, realmId: string, strandId?: string): boolean {
  const prefix = "/chat/";
  if (!url.pathname.startsWith(prefix)) return false;
  try {
    const parts = url.pathname.slice(prefix.length).split("/");
    if (decodeURIComponent(parts[0]) !== realmId) return false;
    if (parts.length === 1) return strandId === undefined;
    if (parts.length !== 2) return false;
    const strand = decodeURIComponent(parts[1]);
    return /^ak:strand:[A-Za-z0-9_-]{44}$/.test(strand)
      && (strandId === undefined || strand === strandId);
  } catch {
    return false;
  }
}

// Glory reads the current location on popstate. pushState alone emits no event.
export function pushAppRoute(path: string): void {
  window.history.pushState({}, "", path);
  window.dispatchEvent(new PopStateEvent("popstate", { state: window.history.state }));
}
