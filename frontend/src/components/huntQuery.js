// Pure helpers for the Hunt subgraph query UI.

export const DEFAULT_HUNT_QUERY = () => ({
  input: '',
  matchMode: 'any',
  regex: false,
  includeAncestry: true,
  includeDescendants: true,
  hops: 1,
});

/**
 * Split multi-line operator input into trimmed, non-empty, de-duplicated terms.
 */
export function parseHuntTerms(input) {
  if (typeof input !== 'string') return [];
  const seen = new Set();
  const terms = [];
  for (const line of input.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      terms.push(trimmed);
    }
  }
  return terms;
}

/**
 * Build the request payload for `api.buildSubgraph`, or `null` when no terms exist.
 */
export function buildSubgraphRequest(query, { rangeFrom = null, rangeTo = null } = {}) {
  const terms = parseHuntTerms(query?.input || '');
  if (terms.length === 0) return null;
  const hops = Number.isInteger(query?.hops)
    ? Math.min(3, Math.max(0, query.hops))
    : 1;
  return {
    terms,
    matchMode: query?.matchMode === 'all' ? 'all' : 'any',
    regex: Boolean(query?.regex),
    includeAncestry: query?.includeAncestry !== false,
    includeDescendants: query?.includeDescendants !== false,
    hops,
    from: rangeFrom,
    to: rangeTo,
  };
}

/**
 * Extract compact display metadata for the clickable Direct Matches list.
 */
export function summarizeMatchedElements(elements, matchedIds) {
  if (!Array.isArray(elements) || !Array.isArray(matchedIds) || matchedIds.length === 0) {
    return [];
  }
  const byId = new Map(elements.map(el => [el.data.id, el]));
  const summaries = [];
  for (const id of matchedIds) {
    const el = byId.get(id);
    if (!el) continue;
    const isEdge = Boolean(el.data.source);
    const rawLabel = el.data.label || el.data.title || id;
    const firstLine = String(rawLabel).split('\n')[0].trim();
    summaries.push({
      id,
      kind: isEdge ? 'edge' : 'node',
      group: isEdge ? (el.data.event_simplename || 'edge') : (el.data.group || 'node'),
      label: firstLine || id,
    });
  }
  return summaries;
}
