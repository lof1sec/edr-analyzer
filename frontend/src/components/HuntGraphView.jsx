import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import CytoscapeComponent from 'react-cytoscapejs';
import {
  Crosshair,
  Search,
  X,
  Copy,
  Check,
  ZoomIn,
  ZoomOut,
  AlertTriangle,
  Clock,
  Trash2,
} from 'lucide-react';
import { stylesheet, NODE_GROUPS } from './cytoscapeStyles';
import { hiddenDefenderElements } from './defenderEdges';
import {
  DEFAULT_HUNT_QUERY,
  buildSubgraphRequest,
  parseHuntTerms,
  summarizeMatchedElements,
} from './huntQuery';
import { api } from '../api/client';
import EmptyState from './EmptyState';
import { useToast } from '../hooks/useToast';

const LARGE_SUBGRAPH_THRESHOLD = 1500;

function formatDateTime(ms) {
  if (ms == null) return null;
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getDate())}/${p(d.getMonth() + 1)}/${d.getFullYear()}, ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function getHuntLayoutConfig(mode, selectedId, elementCount = 0) {
  const large = elementCount > LARGE_SUBGRAPH_THRESHOLD;
  switch (mode) {
    case 'force':
      return {
        name: 'cose',
        idealEdgeLength: 100,
        nodeOverlap: 20,
        refresh: large ? 5 : 20,
        fit: true,
        padding: 30,
        randomize: false,
        componentSpacing: 80,
        nodeRepulsion: 400000,
        edgeElasticity: 100,
        nestingFactor: 5,
        gravity: 80,
        numIter: large ? 250 : 800,
        animate: !large,
      };
    case 'centered':
      return {
        name: 'concentric',
        fit: true,
        padding: 30,
        minNodeSpacing: 90,
        avoidOverlap: true,
        animate: !large,
        animationDuration: 300,
        concentric: (node) => {
          if (selectedId && selectedId === node.id()) return 100;
          return node.degree();
        },
        levelWidth: () => 1,
      };
    case 'tree':
    default:
      return {
        name: 'breadthfirst',
        directed: true,
        spacingFactor: 1.5,
        fit: true,
        padding: 30,
        animate: !large,
        animationDuration: 300,
        transform: (_node, position) => ({ x: position.y, y: position.x }),
      };
  }
}

const CopyButton = ({ textToCopy }) => {
  const [copied, setCopied] = useState(false);
  const toast = useToast();

  const handleCopy = () => {
    navigator.clipboard.writeText(textToCopy);
    setCopied(true);
    toast.success('Copied to clipboard.');
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="p-1 rounded bg-slate-200 dark:bg-slate-700 hover:bg-slate-300 dark:hover:bg-slate-600 transition-colors text-slate-600 dark:text-slate-300"
      title="Copy JSON"
      aria-label="Copy JSON"
    >
      {copied ? <Check size={14} className="text-green-500" /> : <Copy size={14} />}
    </button>
  );
};

export default function HuntGraphView({ datasetId, graphFilters, huntQuery, setHuntQuery }) {
  const [elements, setElements] = useState([]);
  const [matchedIds, setMatchedIds] = useState([]);
  const [totalMatched, setTotalMatched] = useState(0);
  const [truncated, setTruncated] = useState(false);
  const [hasSearched, setHasSearched] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const [layoutMode, setLayoutMode] = useState('tree');
  const [layoutVersion, setLayoutVersion] = useState(0);
  const [showDefenderReports, setShowDefenderReports] = useState(false);

  const [selectedElement, setSelectedElement] = useState(null);
  const [selectedRawLogs, setSelectedRawLogs] = useState([]);
  const [loadingLogs, setLoadingLogs] = useState(false);

  const cyRef = useRef(null);
  const requestGenRef = useRef(0);
  const logRequestGenRef = useRef(0);

  const rangeFrom = graphFilters?.rangeFrom ?? null;
  const rangeTo = graphFilters?.rangeTo ?? null;
  const hasTimeWindow = rangeFrom != null || rangeTo != null;

  const memoizedStylesheet = useMemo(() => stylesheet(), []);
  const matchedSet = useMemo(() => new Set(matchedIds), [matchedIds]);
  const directMatches = useMemo(
    () => summarizeMatchedElements(elements, matchedIds),
    [elements, matchedIds],
  );

  const hiddenDefender = useMemo(
    () =>
      hiddenDefenderElements(elements, {
        show: showDefenderReports,
        selectedId: selectedElement?.id ?? null,
      }),
    [elements, showDefenderReports, selectedElement?.id],
  );

  const memoizedLayout = useMemo(
    () => getHuntLayoutConfig(layoutMode, selectedElement?.id ?? null, elements.length),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [layoutMode, layoutVersion],
  );

  const updateQuery = useCallback(
    (patch) => setHuntQuery((prev) => ({ ...prev, ...patch })),
    [setHuntQuery],
  );

  const loadElementLogs = useCallback(
    (elementData) => {
      if (!datasetId || !elementData?.id) return;
      const gen = ++logRequestGenRef.current;
      setLoadingLogs(true);
      setSelectedRawLogs([]);
      api
        .getElementLogs(datasetId, elementData.id, { from: rangeFrom, to: rangeTo })
        .then((res) => {
          if (logRequestGenRef.current !== gen) return;
          setSelectedRawLogs(res.raw_logs || []);
        })
        .catch(() => {
          if (logRequestGenRef.current !== gen) return;
          setSelectedRawLogs([]);
        })
        .finally(() => {
          if (logRequestGenRef.current === gen) setLoadingLogs(false);
        });
    },
    [datasetId, rangeFrom, rangeTo],
  );

  const runHunt = useCallback(
    async (e) => {
      if (e) e.preventDefault();
      if (!datasetId) return;
      const req = buildSubgraphRequest(huntQuery, { rangeFrom, rangeTo });
      if (!req) {
        setError('Enter at least one string or pattern (one per line).');
        return;
      }

      const gen = ++requestGenRef.current;
      setLoading(true);
      setError('');
      setSelectedElement(null);
      setSelectedRawLogs([]);

      try {
        const res = await api.buildSubgraph(datasetId, req);
        if (requestGenRef.current !== gen) return;
        const nodes = res.elements?.nodes || [];
        const edges = res.elements?.edges || [];
        setElements([...nodes, ...edges]);
        setMatchedIds(res.matched_ids || []);
        setTotalMatched(res.total_matched || 0);
        setTruncated(Boolean(res.truncated));
        setHasSearched(true);
        setLayoutVersion((v) => v + 1);
      } catch (err) {
        if (requestGenRef.current !== gen) return;
        setError(err.message || 'Failed to build subgraph.');
      } finally {
        if (requestGenRef.current === gen) setLoading(false);
      }
    },
    [datasetId, huntQuery, rangeFrom, rangeTo],
  );

  const clearHunt = () => {
    requestGenRef.current += 1;
    setHuntQuery(DEFAULT_HUNT_QUERY());
    setElements([]);
    setMatchedIds([]);
    setTotalMatched(0);
    setTruncated(false);
    setHasSearched(false);
    setError('');
    setSelectedElement(null);
    setSelectedRawLogs([]);
  };

  // Sync `.seed-match` and `.defender-report-muted` classes onto Cytoscape elements.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    cy.batch(() => {
      cy.elements().forEach((el) => {
        const id = el.id();
        el.toggleClass('seed-match', matchedSet.has(id));
        el.toggleClass('defender-report-muted', hiddenDefender.has(id));
      });
    });
  }, [elements, matchedSet, hiddenDefender]);

  // Run layout when new subgraph data arrives or the user switches layout mode.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed() || elements.length === 0) return;
    const layout = cy.layout(memoizedLayout);
    layout.run();
    return () => {
      layout.stop();
    };
  }, [elements, memoizedLayout]);

  const handleCy = useCallback(
    (cy) => {
      if (cyRef.current === cy) return;
      cyRef.current = cy;

      cy.on('tap', 'node, edge', (evt) => {
        const data = evt.target.data();
        setSelectedElement(data);
        loadElementLogs(data);
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          setSelectedElement(null);
          setSelectedRawLogs([]);
        }
      });
    },
    [loadElementLogs],
  );

  const focusMatch = (id) => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    const el = cy.getElementById(id);
    if (!el || el.empty()) return;
    cy.elements().unselect();
    el.select();
    const data = el.data();
    setSelectedElement(data);
    loadElementLogs(data);
    cy.animate({
      fit: { eles: el.closedNeighborhood(), padding: 80 },
      duration: 250,
    });
  };

  const fitGraph = () => {
    const cy = cyRef.current;
    if (cy && !cy.destroyed()) cy.fit(undefined, 30);
  };

  const zoomBy = (factor) => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed()) return;
    cy.zoom({
      level: cy.zoom() * factor,
      renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
    });
  };

  if (!datasetId) {
    return (
      <div className="flex-1 flex items-center justify-center bg-slate-50 dark:bg-slate-900">
        <EmptyState
          icon={Crosshair}
          title="No Dataset Selected"
          description="Select or upload an EDR dataset from the sidebar to hunt for strings, commands, or regex patterns."
        />
      </div>
    );
  }

  const termCount = parseHuntTerms(huntQuery.input).length;
  const nodeCount = elements.filter((el) => !el.data.source).length;
  const edgeCount = elements.length - nodeCount;

  return (
    <div className="flex-1 flex min-h-0 min-w-0 overflow-hidden bg-slate-100 dark:bg-[#222]">
      {/* Left Hunt Query Panel */}
      <aside className="w-80 shrink-0 flex flex-col border-r border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 overflow-hidden">
        <form onSubmit={runHunt} className="p-3 border-b border-slate-200 dark:border-slate-700 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300 flex items-center gap-1.5">
              <Crosshair size={14} className="text-amber-500" />
              Hunt / Draw Subgraph
            </h2>
            {hasSearched && (
              <button
                type="button"
                onClick={clearHunt}
                className="text-xs text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200 flex items-center gap-1"
                title="Clear hunt query and results"
              >
                <Trash2 size={12} />
                Clear
              </button>
            )}
          </div>

          {hasTimeWindow && (
            <div className="flex items-center gap-1.5 px-2 py-1 rounded bg-blue-50 dark:bg-blue-950/50 border border-blue-200 dark:border-blue-800 text-[11px] text-blue-700 dark:text-blue-300">
              <Clock size={12} className="shrink-0" />
              <span className="truncate">
                Time filter active ({rangeFrom != null ? formatDateTime(rangeFrom) : 'start'} →{' '}
                {rangeTo != null ? formatDateTime(rangeTo) : 'end'})
              </span>
            </div>
          )}

          <div>
            <label
              htmlFor="hunt-terms-input"
              className="block text-[11px] font-semibold text-slate-600 dark:text-slate-300 mb-1"
            >
              Strings or patterns (one per line)
            </label>
            <textarea
              id="hunt-terms-input"
              rows={4}
              value={huntQuery.input}
              onChange={(e) => updateQuery({ input: e.target.value })}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                  e.preventDefault();
                  runHunt();
                }
              }}
              placeholder={'powershell -enc\n192.168.1.50\ncurl.exe'}
              className="w-full rounded border border-slate-300 dark:border-slate-600 bg-slate-50 dark:bg-slate-800 px-2.5 py-1.5 text-xs font-mono text-slate-800 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500 resize-y"
            />
            <div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
              <span>{termCount} {termCount === 1 ? 'term' : 'terms'}</span>
              <span>Ctrl+Enter to run</span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label
                htmlFor="hunt-match-mode"
                className="block text-[11px] font-semibold text-slate-600 dark:text-slate-300 mb-1"
              >
                Match mode
              </label>
              <select
                id="hunt-match-mode"
                value={huntQuery.matchMode}
                onChange={(e) => updateQuery({ matchMode: e.target.value })}
                className="w-full rounded border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 px-2 py-1 text-xs text-slate-800 dark:text-slate-100 outline-none"
              >
                <option value="any">Any (OR)</option>
                <option value="all">All (AND)</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="hunt-hops"
                className="block text-[11px] font-semibold text-slate-600 dark:text-slate-300 mb-1"
              >
                Context hops
              </label>
              <select
                id="hunt-hops"
                value={huntQuery.hops}
                onChange={(e) => updateQuery({ hops: Number(e.target.value) })}
                className="w-full rounded border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 px-2 py-1 text-xs text-slate-800 dark:text-slate-100 outline-none"
              >
                <option value={0}>0 (seeds + tree)</option>
                <option value={1}>1 hop</option>
                <option value={2}>2 hops</option>
                <option value={3}>3 hops</option>
              </select>
            </div>
          </div>

          <div className="space-y-1.5 text-xs text-slate-700 dark:text-slate-200">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={huntQuery.regex}
                onChange={(e) => updateQuery({ regex: e.target.checked })}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Regular expression (case-insensitive)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={huntQuery.includeAncestry}
                onChange={(e) => updateQuery({ includeAncestry: e.target.checked })}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Parent ancestry (walk up Spawns)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={huntQuery.includeDescendants}
                onChange={(e) => updateQuery({ includeDescendants: e.target.checked })}
                className="rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <span>Child processes (walk down Spawns)</span>
            </label>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/50 px-2.5 py-1.5 text-xs text-red-700 dark:text-red-300"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || termCount === 0}
            className="w-full flex items-center justify-center gap-1.5 rounded bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-3 py-1.5 text-xs font-semibold transition-colors"
          >
            <Search size={14} />
            {loading ? 'Building subgraph…' : 'Draw Subgraph'}
          </button>
        </form>

        {/* Direct Matches List */}
        <div className="flex-1 flex flex-col min-h-0 overflow-hidden">
          <div className="px-3 py-2 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between bg-slate-50 dark:bg-slate-800/60">
            <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
              Direct Matches ({totalMatched})
            </span>
            {hasSearched && (
              <span className="text-[10px] text-slate-500 dark:text-slate-400">
                {nodeCount}N / {edgeCount}E
              </span>
            )}
          </div>

          {truncated && (
            <div className="mx-3 mt-2 flex items-start gap-1.5 rounded border border-amber-300 dark:border-amber-700 bg-amber-50 dark:bg-amber-950/40 px-2 py-1.5 text-[11px] text-amber-800 dark:text-amber-300">
              <AlertTriangle size={14} className="shrink-0 mt-0.5" />
              <span>Subgraph hit the safety cap and was truncated. Narrow your terms or reduce hops.</span>
            </div>
          )}

          <div className="flex-1 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
            {!hasSearched ? (
              <p className="p-3 text-xs text-slate-500 dark:text-slate-400">
                Paste suspicious commands, IPs, domains, hashes, or regexes above to reconstruct the causal attack chain.
              </p>
            ) : directMatches.length === 0 ? (
              <p className="p-3 text-xs text-slate-500 dark:text-slate-400">
                No elements matched in this dataset{hasTimeWindow ? ' within the active time window' : ''}.
              </p>
            ) : (
              directMatches.map((item) => {
                const active = selectedElement?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => focusMatch(item.id)}
                    className={`w-full text-left px-3 py-2 text-xs transition-colors hover:bg-slate-50 dark:hover:bg-slate-800 ${
                      active ? 'bg-amber-50 dark:bg-amber-950/40 border-l-2 border-amber-400' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-100 truncate">
                        {item.label}
                      </span>
                      <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-700 text-slate-600 dark:text-slate-300">
                        {item.group}
                      </span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>
      </aside>

      {/* Center Cytoscape Canvas */}
      <div className="flex-1 min-w-0 relative">
        {/* Toolbar */}
        <div className="absolute top-3 left-3 z-10 flex flex-wrap items-center gap-2">
          <select
            value={layoutMode}
            onChange={(e) => {
              setLayoutMode(e.target.value);
              setLayoutVersion((v) => v + 1);
            }}
            aria-label="Subgraph layout"
            className="bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-600 rounded px-2.5 py-1.5 text-xs font-semibold shadow outline-none"
          >
            <option value="tree">Layout: Tree</option>
            <option value="force">Layout: Force-directed</option>
            <option value="centered">Layout: Centered</option>
          </select>

          <button
            type="button"
            onClick={() => setShowDefenderReports((v) => !v)}
            aria-pressed={showDefenderReports}
            className="bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-600 rounded px-2.5 py-1.5 text-xs font-semibold shadow hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
            title="Show or hide Defender event observations and their context (visual only)"
          >
            Defender event observations: {showDefenderReports ? 'Shown' : 'Hidden'}
          </button>

          <button
            type="button"
            onClick={fitGraph}
            disabled={elements.length === 0}
            className="bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-600 rounded px-2.5 py-1.5 text-xs font-semibold shadow hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors"
          >
            Fit Graph
          </button>

          <div className="flex items-center bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-600 rounded shadow overflow-hidden">
            <button
              type="button"
              onClick={() => zoomBy(1 / 1.3)}
              disabled={elements.length === 0}
              className="px-2 py-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50"
              title="Zoom out"
              aria-label="Zoom out"
            >
              <ZoomOut size={15} />
            </button>
            <button
              type="button"
              onClick={() => zoomBy(1.3)}
              disabled={elements.length === 0}
              className="px-2 py-1.5 border-l border-slate-300 dark:border-slate-600 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50"
              title="Zoom in"
              aria-label="Zoom in"
            >
              <ZoomIn size={15} />
            </button>
          </div>
        </div>

        {/* Legend */}
        {elements.length > 0 && (
          <div className="absolute bottom-3 left-3 z-10 bg-white/90 dark:bg-slate-800/90 backdrop-blur border border-slate-200 dark:border-slate-700 rounded p-2 shadow text-[10px] grid grid-cols-2 gap-x-3 gap-y-1 pointer-events-none">
            <div className="flex items-center gap-1.5 text-slate-700 dark:text-slate-200 font-semibold col-span-2">
              <span
                className="inline-block w-3 h-3 rounded-sm border-2"
                style={{ backgroundColor: '#1e293b', borderColor: '#facc15' }}
              />
              <span>Direct match</span>
            </div>
            {NODE_GROUPS.filter((item) => item.group !== 'cluster').map((item) => (
              <div key={item.label} className="flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
                <span
                  className="inline-block w-3 h-3 rounded-sm border"
                  style={{ backgroundColor: item.color, borderColor: item.border }}
                />
                <span>{item.label}</span>
              </div>
            ))}
          </div>
        )}

        {loading && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-white/60 dark:bg-slate-900/60 backdrop-blur-xs">
            <div className="animate-spin rounded-full h-10 w-10 border-b-2 border-blue-500" />
          </div>
        )}

        {elements.length === 0 && !loading ? (
          <div className="w-full h-full flex items-center justify-center">
            <EmptyState
              icon={Crosshair}
              title={hasSearched ? 'No Matching Elements' : 'Hunt Subgraph Canvas'}
              description={
                hasSearched
                  ? 'Try broader terms, switch to Any (OR), or adjust the active time window.'
                  : 'Enter strings or regular expressions on the left and click Draw Subgraph to visualize matching chains.'
              }
            />
          </div>
        ) : (
          <CytoscapeComponent
            elements={elements}
            stylesheet={memoizedStylesheet}
            layout={memoizedLayout}
            cy={handleCy}
            style={{ width: '100%', height: '100%' }}
            wheelSensitivity={0.2}
          />
        )}
      </div>

      {/* Right Element Details Pane */}
      {selectedElement && (
        <aside className="w-96 shrink-0 flex flex-col border-l border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-3 py-2 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between bg-slate-50 dark:bg-slate-800/60">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-xs font-bold text-slate-800 dark:text-slate-100 truncate">
                {selectedElement.source ? 'Edge Details' : 'Node Details'}
              </span>
              {matchedSet.has(selectedElement.id) && (
                <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-amber-100 dark:bg-amber-900/60 text-amber-800 dark:text-amber-200">
                  Direct match
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedElement(null);
                setSelectedRawLogs([]);
              }}
              className="p-1 rounded hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-500"
              aria-label="Close details"
            >
              <X size={14} />
            </button>
          </div>

          <div className="flex-1 overflow-y-auto p-3 space-y-3 text-xs">
            <div className="space-y-1">
              <div className="font-mono font-semibold text-slate-900 dark:text-white break-all">
                {selectedElement.label || selectedElement.id}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400 space-y-0.5">
                {selectedElement.group && <div>Group: {selectedElement.group}</div>}
                {selectedElement.pid && <div>PID: {selectedElement.pid}</div>}
                {selectedElement.username && <div>User: {selectedElement.username}</div>}
                {selectedElement.hostname && <div>Host: {selectedElement.hostname}</div>}
                {selectedElement.event_simplename && (
                  <div>Event: {selectedElement.event_simplename}</div>
                )}
                {selectedElement.first_time != null && (
                  <div>First seen: {formatDateTime(selectedElement.first_time)}</div>
                )}
                {selectedElement.last_time != null && (
                  <div>Last seen: {formatDateTime(selectedElement.last_time)}</div>
                )}
              </div>
              {selectedElement.title && (
                <pre className="mt-2 p-2 rounded bg-slate-100 dark:bg-slate-800 text-[11px] font-mono whitespace-pre-wrap break-all text-slate-700 dark:text-slate-200">
                  {selectedElement.title}
                </pre>
              )}
            </div>

            <div className="border-t border-slate-200 dark:border-slate-700 pt-2">
              <div className="flex items-center justify-between mb-2">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                  Raw Evidence ({selectedRawLogs.length}
                  {selectedElement.raw_logs_total > selectedRawLogs.length
                    ? ` of ${selectedElement.raw_logs_total}`
                    : ''}
                  )
                </span>
              </div>

              {loadingLogs ? (
                <div className="text-slate-500 dark:text-slate-400">Loading raw logs…</div>
              ) : selectedRawLogs.length === 0 ? (
                <div className="text-slate-500 dark:text-slate-400">No raw logs attached.</div>
              ) : (
                <div className="space-y-2">
                  {selectedRawLogs.map((log, idx) => {
                    const serialized = JSON.stringify(log, null, 2);
                    return (
                      <div
                        key={idx}
                        className="rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/80 overflow-hidden"
                      >
                        <div className="flex items-center justify-between px-2 py-1 border-b border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-800">
                          <span className="text-[10px] font-semibold text-slate-500 dark:text-slate-400">
                            Event #{idx + 1}
                          </span>
                          <CopyButton textToCopy={serialized} />
                        </div>
                        <pre className="p-2 text-[10px] font-mono overflow-x-auto max-h-60 text-slate-700 dark:text-slate-200">
                          {serialized}
                        </pre>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        </aside>
      )}
    </div>
  );
}
