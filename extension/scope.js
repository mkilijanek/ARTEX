// ARTEX Traffic Capture — capture scope (GHSA-8rf2-rphq-f7j4).
//
// A captured tab sends everything it loads: other sites, SSO logins, analytics,
// and the ARTEX panel itself when it is opened there. Only requests to the
// capture hosts are kept: the host of the tab when capture starts plus the
// hosts the operator lists, each with its subdomains. ARTEX's own requests are
// never kept. The server applies the task's scope again and redacts
// credentials; this is the first of the two checks, not the only one.
//
// Loaded by the service worker through importScripts and by the tests through
// require; it has no other dependencies.

function normalizeHost(raw) {
  let h = String(raw || "").trim().toLowerCase();
  if (!h) return "";
  if (h.includes("://")) {
    try {
      h = new URL(h).hostname;
    } catch (_) {
      return "";
    }
  } else {
    h = h.replace(/\/.*$/, "");
    const bracketed = h.match(/^\[([^\]]*)\]/);
    if (bracketed) h = bracketed[1];
    else if ((h.match(/:/g) || []).length === 1) h = h.replace(/:\d*$/, ""); // host:port, not a bare IPv6
  }
  return h.replace(/^\[(.*)\]$/, "$1").replace(/^\*\./, "").replace(/^\./, "").replace(/\.$/, "");
}

// captureHosts returns the hosts a capture started on tabUrl keeps: the tab's
// own host and every host listed in extra (comma or whitespace separated).
function captureHosts(tabUrl, extra) {
  const out = [];
  const add = (h) => {
    const n = normalizeHost(h);
    if (n && !out.includes(n)) out.push(n);
  };
  try {
    const u = new URL(tabUrl);
    if (u.protocol === "http:" || u.protocol === "https:") add(u.hostname);
  } catch (_) {
    // not a web page: only the listed hosts
  }
  for (const h of String(extra || "").split(/[\s,]+/)) add(h);
  return out;
}

function hostOf(url) {
  try {
    return normalizeHost(new URL(url).hostname);
  } catch (_) {
    return "";
  }
}

// inCaptureScope reports whether url goes to a capture host or a subdomain of one.
function inCaptureScope(url, hosts) {
  const h = hostOf(url);
  if (!h) return false;
  return (hosts || []).some((s) => s && (h === s || h.endsWith("." + s)));
}

// isArtexRequest reports whether a request is ARTEX's own: it goes to the
// configured ARTEX origin, or it carries the extension's token anywhere in its
// URL or headers.
function isArtexRequest(url, headers, serverUrl, token) {
  if (serverUrl) {
    try {
      if (new URL(url).origin === new URL(serverUrl).origin) return true;
    } catch (_) {
      // an unparsable URL is not captured either (inCaptureScope)
    }
  }
  if (token && token.length >= 8) {
    if (String(url).includes(token)) return true;
    for (const v of Object.values(headers || {})) {
      if (String(v).includes(token)) return true;
    }
  }
  return false;
}

// shouldCapture is the filter applied to every request the tab sends.
function shouldCapture(url, headers, cfg) {
  if (!cfg || !inCaptureScope(url, cfg.hosts)) return false;
  return !isArtexRequest(url, headers, cfg.serverUrl, cfg.token);
}

const ArtexScope = { normalizeHost, captureHosts, inCaptureScope, isArtexRequest, shouldCapture };
if (typeof module !== "undefined" && module.exports) module.exports = ArtexScope;
