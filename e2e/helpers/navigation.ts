// The router may preserve percent encoding or render the decoded Realm ID.
// Match a Realm and, when present, one complete standalone Chat ID.
export function matchesRealmChatRoute(url: URL, realmId: string): boolean {
  const prefix = "/chat/";
  if (!url.pathname.startsWith(prefix)) return false;
  try {
    const parts = url.pathname.slice(prefix.length).split("/");
    return decodeURIComponent(parts[0]) === realmId && (parts.length === 1 ||
      (parts.length === 2 && /^ak:strand:[A-Za-z0-9_-]{44}$/.test(decodeURIComponent(parts[1]))));
  } catch {
    return false;
  }
}

// Glory reads the current location on popstate. pushState alone emits no event.
export function pushAppRoute(path: string): void {
  window.history.pushState({}, "", path);
  window.dispatchEvent(new PopStateEvent("popstate", { state: window.history.state }));
}
