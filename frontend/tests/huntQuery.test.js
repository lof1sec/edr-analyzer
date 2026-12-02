import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_HUNT_QUERY,
  parseHuntTerms,
  buildSubgraphRequest,
  summarizeMatchedElements,
} from '../src/components/huntQuery.js';

test('parseHuntTerms splits lines, trims whitespace, skips blanks, and de-duplicates', () => {
  assert.deepEqual(
    parseHuntTerms('  powershell -enc  \r\n\n192.168.1.1\npowershell -enc\n  curl.exe  '),
    ['powershell -enc', '192.168.1.1', 'curl.exe'],
  );
  assert.deepEqual(parseHuntTerms('   \n\t\n'), []);
  assert.deepEqual(parseHuntTerms(null), []);
});

test('buildSubgraphRequest returns null for empty terms and builds normalized payloads', () => {
  assert.equal(buildSubgraphRequest(DEFAULT_HUNT_QUERY()), null);

  const req = buildSubgraphRequest(
    {
      input: 'whoami\ncmd.exe',
      matchMode: 'all',
      regex: true,
      includeAncestry: true,
      includeDescendants: false,
      hops: 9,
    },
    { rangeFrom: 1000, rangeTo: 2000 },
  );
  assert.deepEqual(req, {
    terms: ['whoami', 'cmd.exe'],
    matchMode: 'all',
    regex: true,
    includeAncestry: true,
    includeDescendants: false,
    hops: 3,
    from: 1000,
    to: 2000,
  });
});

test('summarizeMatchedElements returns compact node and edge display metadata', () => {
  const elements = [
    { data: { id: '300@H1', label: 'powershell.exe\nPID: 300', group: 'process' } },
    { data: { id: 'edge_1', source: '200@H1', target: '300@H1', label: 'Spawns', event_simplename: 'ProcessCreated' } },
  ];
  assert.deepEqual(summarizeMatchedElements(elements, ['300@H1', 'edge_1', 'missing']), [
    { id: '300@H1', kind: 'node', group: 'process', label: 'powershell.exe' },
    { id: 'edge_1', kind: 'edge', group: 'ProcessCreated', label: 'Spawns' },
  ]);
});
