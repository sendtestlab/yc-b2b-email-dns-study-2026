import { Resolver } from 'node:dns/promises';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const DATASET_URL = 'https://yc-oss.github.io/api/companies/all.json';
const EXCLUDED_HOSTS = new Set([
  'linkedin.com',
  'github.com',
  'twitter.com',
  'x.com',
  'notion.site',
  'notion.so',
  'linktr.ee',
  'facebook.com',
  'instagram.com',
  'youtube.com',
  'medium.com',
  'substack.com',
  'carrd.co',
  'webflow.io',
  'ycombinator.com',
  'google.com',
  'apple.com',
]);

const BUCKETS = ['1-10', '11-50', '51-250', '251+'];

function getSizeBucket(teamSize) {
  if (typeof teamSize !== 'number' || !Number.isFinite(teamSize) || teamSize <= 0) return null;
  if (teamSize <= 10) return '1-10';
  if (teamSize <= 50) return '11-50';
  if (teamSize <= 250) return '51-250';
  return '251+';
}

function extractDomain(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return null;
  let u = rawUrl.trim();
  if (!/^https?:\/\//i.test(u)) u = 'https://' + u;
  try {
    const parsed = new URL(u);
    let host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (!host.includes('.') || host.length < 4) return null;
    for (const ex of EXCLUDED_HOSTS) {
      if (host === ex || host.endsWith('.' + ex)) return null;
    }
    return host;
  } catch {
    return null;
  }
}

function withTimeout(promise, ms = 4000) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('TIMEOUT')), ms)),
  ]);
}

function classifyMx(mxRecords) {
  if (!Array.isArray(mxRecords) || mxRecords.length === 0) {
    return { provider: 'No MX / Unroutable', primaryMx: null };
  }
  const sorted = [...mxRecords].sort((a, b) => a.priority - b.priority);
  const exchanges = sorted.map((r) => String(r.exchange || '').toLowerCase());
  const primary = exchanges[0] || null;
  const joined = exchanges.join(' ');

  if (/pphosted\.com|ppe-hosted\.com|proofpoint\.com/.test(joined)) {
    return { provider: 'Proofpoint', primaryMx: primary };
  }
  if (/mimecast\.com/.test(joined)) {
    return { provider: 'Mimecast', primaryMx: primary };
  }
  if (/barracudanetworks\.com/.test(joined)) {
    return { provider: 'Barracuda', primaryMx: primary };
  }
  if (/mxrecord\.io|mxrecord\.mx/.test(joined)) {
    return { provider: 'Cloudflare Area 1', primaryMx: primary };
  }
  if (/mx\.cloudflare\.net/.test(joined)) {
    return { provider: 'Cloudflare Email Routing', primaryMx: primary };
  }
  if (/google\.com|googlemail\.com|smtp\.google\.com/.test(joined)) {
    return { provider: 'Google Workspace', primaryMx: primary };
  }
  if (/mail\.protection\.outlook\.com|outlook\.com/.test(joined)) {
    return { provider: 'Microsoft 365', primaryMx: primary };
  }
  return { provider: 'Other / Custom SMTP', primaryMx: primary };
}

function inspectSpf(txtRes) {
  if (!txtRes || txtRes.status === 'lookup_error') {
    return { status: 'lookup_error', policy: 'lookup_error', lookupCount: 0, exceeds10Lookups: false };
  }
  const txtRecords = txtRes.records;
  if (!Array.isArray(txtRecords) || txtRecords.length === 0) {
    return { status: 'missing', policy: 'missing', lookupCount: 0, exceeds10Lookups: false };
  }
  const flattened = txtRecords.map((chunks) => chunks.join(''));
  const spfRecords = flattened.filter((s) => /^v=spf1(\s|$)/i.test(s.trim()));

  if (spfRecords.length === 0) {
    return { status: 'missing', policy: 'missing', lookupCount: 0, exceeds10Lookups: false };
  }

  const spf = spfRecords[0].trim();
  const status = spfRecords.length > 1 ? 'duplicate_error' : 'present';

  let policy = 'none';
  if (/(?:^|\s)-all(?:\s|$)/i.test(spf)) policy = '-all';
  else if (/(?:^|\s)~all(?:\s|$)/i.test(spf)) policy = '~all';
  else if (/(?:^|\s)\?all(?:\s|$)/i.test(spf)) policy = '?all';
  else if (/(?:^|\s)\+?all(?:\s|$)/i.test(spf)) policy = '+all';

  const tokens = spf.split(/\s+/);
  let lookupCount = 0;
  for (const tok of tokens) {
    const clean = tok.replace(/^[+\-~?]/, '').toLowerCase();
    if (
      clean.startsWith('include:') ||
      clean.startsWith('redirect=') ||
      clean.startsWith('exists:') ||
      clean === 'a' ||
      clean.startsWith('a:') ||
      clean.startsWith('a/') ||
      clean === 'mx' ||
      clean.startsWith('mx:') ||
      clean.startsWith('mx/') ||
      clean === 'ptr' ||
      clean.startsWith('ptr:')
    ) {
      lookupCount++;
    }
  }

  return {
    status,
    policy,
    lookupCount,
    exceeds10Lookups: lookupCount > 10,
  };
}

function inspectDmarc(txtRes) {
  if (!txtRes || txtRes.status === 'lookup_error') return 'lookup_error';
  const txtRecords = txtRes.records;
  if (!Array.isArray(txtRecords) || txtRecords.length === 0) return 'missing';
  const flattened = txtRecords.map((chunks) => chunks.join(''));
  const dmarc = flattened.find((s) => /^v=dmarc1\b/i.test(s.trim()));
  if (!dmarc) return 'missing';
  const match = dmarc.match(/(?:^|;|\s)p\s*=\s*(reject|quarantine|none)\b/i);
  return match ? match[1].toLowerCase() : 'none';
}

function inspectBimi(txtRes) {
  if (!txtRes || txtRes.status === 'lookup_error') return false;
  const txtRecords = txtRes.records;
  if (!Array.isArray(txtRecords) || txtRecords.length === 0) return false;
  const flattened = txtRecords.map((chunks) => chunks.join(''));
  return flattened.some((s) => /^v=bimi1\b/i.test(s.trim()));
}

function isConfirmedAbsentDnsError(err) {
  const code = String(err?.code || '').toUpperCase();
  return code === 'ENODATA' || code === 'ENOTFOUND';
}

async function resolveMxWithRetry(resolver, domain) {
  const timeouts = [5000, 7000, 9000];
  for (let i = 0; i < timeouts.length; i++) {
    try {
      return await withTimeout(resolver.resolveMx(domain), timeouts[i]);
    } catch (err) {
      if (isConfirmedAbsentDnsError(err)) return [];
      if (i < timeouts.length - 1) {
        await new Promise((r) => setTimeout(r, 250 * (i + 1)));
      }
    }
  }
  return [];
}

async function resolveTxtWithRetry(resolver, host) {
  const timeouts = [5000, 7000, 9000];
  for (let i = 0; i < timeouts.length; i++) {
    try {
      const records = await withTimeout(resolver.resolveTxt(host), timeouts[i]);
      return { status: 'ok', records };
    } catch (err) {
      if (isConfirmedAbsentDnsError(err)) {
        return { status: 'missing', records: [] };
      }
      if (i < timeouts.length - 1) {
        await new Promise((r) => setTimeout(r, 250 * (i + 1)));
      }
    }
  }
  return { status: 'lookup_error', records: [] };
}

async function auditDomain(resolver, item) {
  const { domain, company, bucket, teamSize } = item;

  const [mxRecords, txtRes, dmarcRes, bimiRes] = await Promise.all([
    resolveMxWithRetry(resolver, domain),
    resolveTxtWithRetry(resolver, domain),
    resolveTxtWithRetry(resolver, `_dmarc.${domain}`),
    resolveTxtWithRetry(resolver, `default._bimi.${domain}`),
  ]);

  const mxInfo = classifyMx(mxRecords);
  const spfInfo = inspectSpf(txtRes);
  const dmarcPolicy = inspectDmarc(dmarcRes);
  const bimiPresent = inspectBimi(bimiRes);

  return {
    domain,
    company,
    bucket,
    teamSize,
    mxProvider: mxInfo.provider,
    primaryMx: mxInfo.primaryMx,
    spfStatus: spfInfo.status,
    spfPolicy: spfInfo.policy,
    spfLookupCount: spfInfo.lookupCount,
    spfExceeds10: spfInfo.exceeds10Lookups,
    dmarcPolicy,
    bimiPresent,
  };
}

function pct(n, total) {
  if (!total) return 0;
  return Number(((n / total) * 100).toFixed(1));
}

function summarizeGroup(rows) {
  const total = rows.length;
  const mxCounts = {
    'Google Workspace': 0,
    'Microsoft 365': 0,
    Proofpoint: 0,
    Mimecast: 0,
    Barracuda: 0,
    'Cloudflare Area 1': 0,
    'Cloudflare Email Routing': 0,
    'Other / Custom SMTP': 0,
  };
  const spfPolicyCounts = { '-all': 0, '~all': 0, '?all': 0, '+all': 0, none: 0, missing: 0, lookup_error: 0 };
  let spfDuplicateErrors = 0;
  let spfExceeds10 = 0;
  const dmarcCounts = { reject: 0, quarantine: 0, none: 0, missing: 0, lookup_error: 0 };
  let bimiCount = 0;

  for (const r of rows) {
    if (mxCounts[r.mxProvider] !== undefined) mxCounts[r.mxProvider]++;
    if (spfPolicyCounts[r.spfPolicy] !== undefined) spfPolicyCounts[r.spfPolicy]++;
    if (r.spfStatus === 'duplicate_error') spfDuplicateErrors++;
    if (r.spfExceeds10) spfExceeds10++;
    if (dmarcCounts[r.dmarcPolicy] !== undefined) dmarcCounts[r.dmarcPolicy]++;
    if (r.bimiPresent) bimiCount++;
  }

  const securityGatewayTotal =
    mxCounts.Proofpoint + mxCounts.Mimecast + mxCounts.Barracuda + mxCounts['Cloudflare Area 1'];
  const dmarcEnforcedTotal = dmarcCounts.reject + dmarcCounts.quarantine;
  const spfResolvedTotal = total - spfPolicyCounts.lookup_error;
  const dmarcResolvedTotal = total - dmarcCounts.lookup_error;

  return {
    total,
    mx: Object.fromEntries(
      Object.entries(mxCounts).map(([k, v]) => [k, { count: v, pct: pct(v, total) }])
    ),
    security_gateways_combined: {
      count: securityGatewayTotal,
      pct: pct(securityGatewayTotal, total),
    },
    spf: {
      resolved_total: spfResolvedTotal,
      policies: Object.fromEntries(
        Object.entries(spfPolicyCounts).map(([k, v]) => [
          k,
          { count: v, pct: k === 'lookup_error' ? pct(v, total) : pct(v, spfResolvedTotal) },
        ])
      ),
      duplicate_errors: { count: spfDuplicateErrors, pct: pct(spfDuplicateErrors, spfResolvedTotal) },
      exceeds_10_lookups: { count: spfExceeds10, pct: pct(spfExceeds10, spfResolvedTotal) },
    },
    dmarc: {
      resolved_total: dmarcResolvedTotal,
      policies: Object.fromEntries(
        Object.entries(dmarcCounts).map(([k, v]) => [
          k,
          { count: v, pct: k === 'lookup_error' ? pct(v, total) : pct(v, dmarcResolvedTotal) },
        ])
      ),
      enforced_combined: { count: dmarcEnforcedTotal, pct: pct(dmarcEnforcedTotal, dmarcResolvedTotal) },
    },
    bimi: { count: bimiCount, pct: pct(bimiCount, total) },
  };
}

async function main() {
  console.log('Fetching YC B2B companies catalog...');
  const res = await fetch(DATASET_URL);
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching dataset`);
  const allCompanies = await res.json();

  const seenDomains = new Set();
  const byBucket = { '1-10': [], '11-50': [], '51-250': [], '251+': [] };

  for (const c of allCompanies) {
    if (c.status !== 'Active' && c.status !== 'Public') continue;
    const isB2B = c.industry === 'B2B' || (Array.isArray(c.industries) && c.industries.includes('B2B'));
    if (!isB2B) continue;
    const bucket = getSizeBucket(c.team_size);
    if (!bucket) continue;
    const domain = extractDomain(c.website);
    if (!domain || seenDomains.has(domain)) continue;
    seenDomains.add(domain);
    byBucket[bucket].push({
      domain,
      company: c.name,
      bucket,
      teamSize: c.team_size,
    });
  }

  console.log(
    'Available per bucket:',
    Object.fromEntries(BUCKETS.map((b) => [b, byBucket[b].length]))
  );

  // Sample all 251+, 51-250, 11-50 and top up from 1-10 to reach 1,400 domains (>=1,000 resolved)
  const targetTotal = 1400;
  const selected = [
    ...byBucket['251+'],
    ...byBucket['51-250'],
    ...byBucket['11-50'],
  ];
  const remaining = Math.max(0, targetTotal - selected.length);
  selected.push(...byBucket['1-10'].slice(0, remaining));
  console.log(`Auditing ${selected.length} stratified B2B domains via 1.1.1.1 / 8.8.8.8...`);

  const resolver = new Resolver();
  resolver.setServers(['1.1.1.1', '8.8.8.8']);

  const results = [];
  const CONCURRENCY = 8;
  for (let i = 0; i < selected.length; i += CONCURRENCY) {
    const batch = selected.slice(i, i + CONCURRENCY);
    const batchResults = await Promise.all(batch.map((item) => auditDomain(resolver, item)));
    results.push(...batchResults);
    if (results.length % 300 === 0 || i + CONCURRENCY >= selected.length) {
      console.log(`Processed ${Math.min(i + CONCURRENCY, selected.length)} / ${selected.length}`);
    }
  }

  const resolvedWithMx = results.filter((r) => r.mxProvider !== 'No MX / Unroutable');
  const unroutableCount = results.length - resolvedWithMx.length;

  const bucketSummaries = {};
  for (const b of BUCKETS) {
    bucketSummaries[b] = summarizeGroup(resolvedWithMx.filter((r) => r.bucket === b));
  }

  const output = {
    audited_on_utc: new Date().toISOString(),
    checked_date: new Date().toISOString().slice(0, 10),
    dataset_source: 'Y Combinator Active/Public B2B Company Directory (yc-oss/api)',
    dns_resolvers: ['1.1.1.1', '8.8.8.8'],
    domains_sampled: results.length,
    domains_resolved_with_mx: resolvedWithMx.length,
    domains_no_mx_excluded: unroutableCount,
    overall: summarizeGroup(resolvedWithMx),
    by_team_size: bucketSummaries,
    sample_log: resolvedWithMx.slice(0, 20).map((r) => ({
      domain: r.domain,
      company: r.company,
      team_size_bucket: r.bucket,
      mx_provider: r.mxProvider,
      primary_mx: r.primaryMx,
      spf_policy: r.spfPolicy,
      spf_lookups: r.spfLookupCount,
      dmarc_policy: r.dmarcPolicy,
    })),
  };

  const outPath = resolve(process.cwd(), 'data/b2b-dns-study-2026.json');
  writeFileSync(outPath, JSON.stringify(output, null, 2) + '\n', 'utf8');

  const csvCell = (val) => {
    const s = val === null || val === undefined ? '' : String(val);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const csvHeader = [
    'domain',
    'company',
    'team_size_bucket',
    'mx_provider',
    'primary_mx',
    'spf_status',
    'spf_policy',
    'spf_lookups',
    'dmarc_policy',
    'bimi_present',
  ].join(',');
  const csvRows = resolvedWithMx.map((r) =>
    [
      r.domain,
      r.company,
      r.bucket,
      r.mxProvider,
      r.primaryMx,
      r.spfStatus,
      r.spfPolicy,
      r.spfLookupCount,
      r.dmarcPolicy,
      r.bimiPresent ? 'true' : 'false',
    ]
      .map(csvCell)
      .join(',')
  );
  const publicDataDir = resolve(process.cwd(), 'public/data');
  mkdirSync(publicDataDir, { recursive: true });
  const csvPath = resolve(publicDataDir, 'b2b-dns-study-2026-domains.csv');
  writeFileSync(csvPath, [csvHeader, ...csvRows].join('\n') + '\n', 'utf8');
  console.log(`Wrote ${csvPath} (${csvRows.length} domain rows).`);
  console.log(`Wrote ${outPath} with ${resolvedWithMx.length} resolved B2B domains.`);
  console.log('Overall MX:', JSON.stringify(output.overall.mx));
  console.log('Overall Security Gateways:', JSON.stringify(output.overall.security_gateways_combined));
  console.log('Overall DMARC:', JSON.stringify(output.overall.dmarc));
  console.log('Overall SPF:', JSON.stringify(output.overall.spf));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
