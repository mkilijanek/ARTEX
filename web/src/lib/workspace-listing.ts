import type { WorkspaceListing } from "./types";

// The server lists a directory in bounded pages (#842). listingTruncationNotice says what the page shows when the
// reply is not the whole directory; null when it is, or when the server predates the bound (no fields).
// pageStart is the number of entries on the pages before this one.
export function listingTruncationNotice(listing: WorkspaceListing | null | undefined, pageStart = 0): string | null {
  if (!listing?.truncated) return null;
  const shown = listing.entries.length;
  const total = listing.total_seen ?? 0;
  const of = listing.total_exact === false ? `at least ${total}` : `${total}`;
  if (shown === 0) return `Listing truncated: no entries on this page of ${of}.`;
  return `Listing truncated: showing entries ${pageStart + 1}–${pageStart + shown} of ${of}.`;
}
