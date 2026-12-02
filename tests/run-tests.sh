#!/bin/bash

# Unit tests for the Cyber Sentry fetch scripts and SentryModel.
#
# Runs the scripts against a mock environment: a fixture advisory cache, a fake
# `pacman` on PATH, and an isolated XDG_RUNTIME_DIR. Live endpoints are used
# for cve-fetch, epss-fetch, exploitdb-fetch, and alerts-fetch when reachable.

set -uo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)

pass=0
fail=0
fails=()

t() {
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then
    pass=$((pass + 1))
    echo "  PASS  $desc"
  else
    fail=$((fail + 1))
    fails+=("$desc")
    echo "  FAIL  $desc"
  fi
}

old_path=$PATH
old_runtime=${XDG_RUNTIME_DIR:-}
old_fake=${FAKE_INSTALLED:-}

new_env() {
  mktemp -d "${TMPDIR:-/tmp}/sentry-test.XXXXXX"
}

mocked_pacman() {
  local env=$1
  mkdir -p "$env/bin"
  cat >"$env/bin/pacman" <<'EOF'
#!/bin/bash
# Mock pacman: prints the lines of FAKE_INSTALLED as "name version".
if [[ -n ${FAKE_INSTALLED:-} ]]; then
  while IFS= read -r line; do
    [[ -n $line ]] && printf '%s\n' "$line"
  done <<<"$FAKE_INSTALLED"
fi
exit 0
EOF
  chmod +x "$env/bin/pacman"
}

echo
echo "== arch-fetch correlation =="

env=$(new_env)
mocked_pacman "$env"
mkdir -p "$env/cache/omarchy-cyber-sentry"

cat >"$env/cache/omarchy-cyber-sentry/arch-advisories.json" <<'EOF'
[
  {"name":"AVG-VULN","packages":["mypkg"],"affected":"1.0-1","fixed":"2.0-1","severity":"High","type":"multiple issues","issues":["CVE-2026-0001"],"issue_date":"2026-01-01","status":"Fixed"},
  {"name":"AVG-CURRENT","packages":["mypkg"],"affected":"1.0-1","fixed":"1.0-1","severity":"Low","type":"integer overflow","issues":["CVE-2026-0002"],"issue_date":"2026-01-02","status":"Fixed"},
  {"name":"AVG-MISSING","packages":["not-installed"],"affected":"1.0-1","fixed":"2.0-1","severity":"Critical","type":"rce","issues":["CVE-2026-0003"],"issue_date":"2026-01-03","status":"Fixed"},
  {"name":"AVG-OPEN","packages":["mypkg"],"affected":"2.0-1","fixed":null,"severity":"Medium","type":"dos","issues":["CVE-2026-0004"],"issue_date":"2026-01-04","status":"Vulnerable"},
  {"name":"AVG-PAST","packages":["mypkg"],"affected":"0.5-1","fixed":null,"severity":"High","type":"info","issues":["CVE-2026-0009"],"issue_date":"2026-01-09","status":"Vulnerable"},
  {"name":"AVG-NOTAFECTED","packages":["mypkg"],"affected":"1.0-1","fixed":null,"severity":"High","type":"info","issues":["CVE-2026-0008"],"issue_date":"2026-01-08","status":"Not affected"},
  {"name":"AVG-EPOCH","packages":["epkg"],"affected":"1:9.9-1","fixed":"2:1.0-1","severity":"High","type":"bof","issues":["CVE-2026-0005"],"issue_date":"2026-01-05","status":"Fixed"},
  {"name":"AVG-PKGREL","packages":["pkg2"],"affected":"1.0-1","fixed":"1.0-2","severity":"High","type":"xss","issues":["CVE-2026-0006"],"issue_date":"2026-01-06","status":"Fixed"},
  {"name":"AVG-MULTI","packages":["a","b"],"affected":"1.0-1","fixed":"2.0-1","severity":"Critical","type":"rce","issues":["CVE-2026-0007"],"issue_date":"2026-01-07","status":"Fixed"}
]
EOF

export FAKE_INSTALLED=$'mypkg 1.0-1\nepkg 2:1.0-1\npkg2 1.0-2\na 1.5-1\nb 2.0-1'
export XDG_RUNTIME_DIR="$env/cache"
export PATH="$env/bin:$PATH"
# arch-fetch resolves pacman via a hardcoded absolute path (not ambient
# PATH) for security, so the PATH prepend above no longer reaches it — this
# explicit test-only seam (see _sentry-lib.sh) is what actually redirects
# it to the mock.
export SENTRY_TEST_PACMAN="$env/bin/pacman"

arch_out=$(./arch-fetch)
arch_json=$(jq -c . <<<"$arch_out")

t "advisory with installed < fixed is affected" \
  jq -e 'any(.advisories[]; .name == "AVG-VULN")' <<<"$arch_json"
t "advisory with installed == fixed is not affected" \
  jq -e 'all(.advisories[]; .name != "AVG-CURRENT")' <<<"$arch_json"
t "advisory for uninstalled package is not affected" \
  jq -e 'all(.advisories[]; .name != "AVG-MISSING")' <<<"$arch_json"
t "advisory with no fixed version but Vulnerable status flags package" \
  jq -e '.advisories[] | select(.name == "AVG-OPEN") | .unfixed == true' <<<"$arch_json"
t "open advisory with installed past the affected version is excluded" \
  jq -e 'all(.advisories[]; .name != "AVG-PAST")' <<<"$arch_json"
t "open advisory past the affected version is listed as unconfirmed" \
  jq -e '(.unconfirmed | length) == 1 and .unconfirmed[0].name == "AVG-PAST" and .unconfirmed[0].packages == "mypkg=1.0-1"' <<<"$arch_json"
t "advisory marked Not affected is excluded" \
  jq -e 'all(.advisories[]; .name != "AVG-NOTAFECTED")' <<<"$arch_json"
t "epoch-aware: newer epoch is not affected" \
  jq -e 'all(.advisories[]; .name != "AVG-EPOCH")' <<<"$arch_json"
t "pkgrel-aware: higher pkgrel is not affected" \
  jq -e 'all(.advisories[]; .name != "AVG-PKGREL")' <<<"$arch_json"
t "multi-package advisory lists only vulnerable package" \
  jq -e '.advisories[] | select(.name == "AVG-MULTI") | .packages == "a=1.5-1"' <<<"$arch_json"
t "advisory carries cves, severity, date, fixed" \
  jq -e '.advisories[] | select(.name == "AVG-VULN") | (.cves | length == 1) and (.severity == "High") and (.date == "2026-01-01") and (.fixed == "2.0-1")' <<<"$arch_json"
t "ok flag and installedChecked count present" \
  jq -e '.ok == true and .installedChecked == 5 and (.advisories | length) == 3' <<<"$arch_json"

echo
echo "== kev-fetch parsing =="

env2=$(new_env)
mkdir -p "$env2/cache/omarchy-cyber-sentry"
# The "recent" fixture entry's dateAdded must stay within --recent-days of
# whenever this suite runs, since kev-fetch computes its cutoff relative to
# the current wall-clock date, not a fixed point in time.
recent_date=$(date -u -d "2 days ago" +%Y-%m-%d 2>/dev/null || date -u -v-2d +%Y-%m-%d 2>/dev/null || "")
cat >"$env2/cache/omarchy-cyber-sentry/kev-catalog.json" <<EOF
{"catalogVersion":"2026.08.15","dateReleased":"2026-08-15T12:00:00Z","count":2,"vulnerabilities":[
  {"cveID":"CVE-2026-1001","vendorProject":"Acme","product":"Widget","vulnerabilityName":"Bad Widget","dateAdded":"$recent_date","shortDescription":"Exploited.","requiredAction":"Patch.","dueDate":"2026-09-05","knownRansomwareCampaignUse":"Known"},
  {"cveID":"CVE-2026-1002","vendorProject":"Globex","product":"Doohickey","vulnerabilityName":"Old Doohickey","dateAdded":"2026-01-01","shortDescription":"Old.","requiredAction":"Patch.","dueDate":"2026-01-22","knownRansomwareCampaignUse":"Unknown"}
]}
EOF
export XDG_RUNTIME_DIR="$env2/cache"

kev_out=$(./kev-fetch)
kev_json=$(jq -c . <<<"$kev_out")
t "kev-fetch parses the fixture and reports count" \
  jq -e '.ok == true and .count == 2' <<<"$kev_json"
t "kev-fetch emits the catalog fields" \
  jq -e '.vulnerabilities[0] | (.cveID == "CVE-2026-1001") and (.knownRansomwareCampaignUse == "Known") and (.shortDescription | length > 0)' <<<"$kev_json"

kev_recent=$(./kev-fetch --recent-days 7)
kev_recent_json=$(jq -c . <<<"$kev_recent")
t "kev-fetch --recent-days filters by dateAdded" \
  jq -e '.count == 1 and .vulnerabilities[0].cveID == "CVE-2026-1001"' <<<"$kev_recent_json"

echo
echo "== SentryModel.js functions =="

export PATH="$old_path"

model_test=$(node -e "
  const fs = require('fs');
  let src = fs.readFileSync(process.argv[1], 'utf8');
  src = src.replace(/^\\.pragma library\\s*\\n/m, '');
  const fns = [...src.matchAll(/function\\s+(\\w+)\\s*\\(/g)].map(m => m[1]);
  const exportLines = fns.map(f => 'exports.' + f + ' = ' + f + ';').join('\\n');
  const mod = {};
  new Function('exports', src + '\\n' + exportLines)(mod);

  // --- ransomware mapping ---
  const r1 = mod.kevRow({knownRansomwareCampaignUse:'Known',cveID:'CVE-2026-1001',vendorProject:'A',product:'B',vulnerabilityName:'X',dateAdded:'2026-01-01',shortDescription:'d',requiredAction:'a',dueDate:'2026-02-01'});
  const r2 = mod.kevRow({knownRansomwareCampaignUse:'Unknown',cveID:'CVE-2026-1002'});
  const r3 = mod.kevRow({cveID:'CVE-2026-1003'});

  // --- installed field ---
  const r4 = mod.kevRow({cveID:'CVE-X',vendorProject:'A',product:'B'});
  const r5 = mod.kevRow({cveID:'CVE-X'});

  // --- epss merge ---
  const archRow = mod.archRow({name:'AVG-1',severity:'High',packages:'foo',fixed:'2.0',cves:['CVE-2026-0001'],date:'2026-01-01'});
  const kevR = mod.kevRow({cveID:'CVE-2026-0002',vendorProject:'X',product:'Y',vulnerabilityName:'Z',dateAdded:'2026-08-01'});
  const rows = [archRow, kevR];
  const epssParsed = {ok:true,scores:{'CVE-2026-0001':{epss:'0.95',percentile:'0.99'},'CVE-2026-0002':{epss:'0.10',percentile:'0.50'}}};
  mod.epssMerge(rows, epssParsed);
  const epss1 = rows[0].epss;
  const epss2 = rows[1].epss;

  // --- exploit merge ---
  const eRows = [mod.archRow({name:'E1',severity:'High',packages:'bar',fixed:'3.0',cves:['CVE-2026-0010'],date:'2026-02-01'})];
  mod.exploitMerge(eRows, {ok:true,matches:{'CVE-2026-0010':['Title A','Title B']}});
  const exploit1 = eRows[0].exploitTitles.length;

  // --- installMerge ---
  const iRows = [mod.kevRow({cveID:'CVE-2026-0020',vendorProject:'Acme',product:'Widget',dateAdded:'2026-08-01'})];
  mod.installMerge(iRows, {'acme-widget':'1.0','something-else':'2.0'});
  const installed1 = iRows[0].installed;

  const iRows2 = [mod.kevRow({cveID:'CVE-2026-0021',vendorProject:'Tiny',product:'Z',dateAdded:'2026-08-01'})];
  mod.installMerge(iRows2, {'big-package':'1.0'});
  const installed2 = iRows2[0].installed;

  const kmRow = (v, p) => mod.kevRow({cveID:'CVE-1', vendorProject:v, product:p});
  const kmRows = [kmRow('Microsoft','Windows'), kmRow('Plex','Media Server'), kmRow('Sudo','Sudo'), kmRow('Linux','Kernel'), kmRow('Mozilla','Firefox and Thunderbird'), kmRow('FreeType','FreeType')];
  mod.installMerge(kmRows, {'kwindowsystem':'1','perplexity':'1','sudo':'1','linux':'1','firefox':'1','freetype2':'1'});
  const kevMatches = kmRows.map(r => r.installed).join(',');
  const ucRows = mod.buildRows({advisories:[],unconfirmed:[{name:'AVG-U',severity:'High',unconfirmed:true,unfixed:true}]});
  const ucSplit = mod.archRows(ucRows).length + '/' + mod.unconfirmedRows(ucRows).length + '/' + mod.fixableSummary(ucRows).total;
  const fmRows = mod.buildRows({advisories:[],unconfirmed:[{name:'A',unconfirmed:true,packages:'p=1',cves:['CVE-1','CVE-2'],lastAffected:'0.9'}]});
  const fmPart = mod.fixMerge(fmRows, {ok:true,fixed:{'CVE-1|p':{}}}).length;
  const fmAll = mod.fixMerge(fmRows, {ok:true,fixed:{'CVE-1|p':{},'CVE-2|p':{}}}).length;
  const fmKev = [kmRow('Sudo','Sudo')]; mod.installMerge(fmKev, {'sudo':'1'});
  const fmArgs = mod.fixArgs(fmRows.concat(fmKev)).join(' ');
  mod.fixMerge(fmKev, {ok:true,fixed:{'CVE-1|sudo':{}}});
  const fixMerged = fmPart + '/' + fmAll + '/' + fmKev[0].installed + '/' + fmArgs;
  let crashes = 0;
  for (const b of [null, 0, 'x', [], {}, {advisories:5}, {advisories:[null,1,'x',[]]}, {advisories:[],unconfirmed:[null]}, {vulnerabilities:[null]}, {cves:[null]}, {findings:[null]}, {findings:[{aliases:5}]}]) {
    for (let i = 0; i < 7; i++) {
      const a = Array(7).fill(null); a[i] = b;
      try { const r = mod.buildRows(...a); mod.installMerge(r, {sudo:'1'}); mod.fixArgs(r); mod.sortBySeverity(r); mod.affectedCount(b, 'Low'); r.forEach(x => { mod.riskScore(x); mod.notificationText(x); }); } catch (e) { crashes++; }
    }
  }
  const safeOut = mod.safeText('<img src=\"x\">A & B') + '|' + mod.safeText(null) + '|' + mod.safeText('abcdef', 3);
  const states = [{ok:false},{ok:true,stale:true},{ok:true,failed:1},{ok:true}].map(mod.sourceState).join(',');

  // --- kevRecentFilter ---
  var today = new Date().toISOString().slice(0,10);
  var oldDate = '2020-01-01';
  const allKev = [mod.kevRow({cveID:'CVE-NEW',dateAdded:today}), mod.kevRow({cveID:'CVE-OLD',dateAdded:oldDate})];
  const recent = mod.kevRecentFilter(allKev, 30);

  // --- markAllSeen ---
  const notif1 = {};
  const markRows = [{id:'X'},{id:'Y'}];
  mod.markAllSeen(markRows, notif1, 1000);
  const seen1 = notif1['X'] === 1000;
  const seen2 = notif1['Y'] === 1000;

  // --- newNotifiable ---
  const hour = 3600000;
  const nn = {'OLD':1000, 'GONE':1000};
  // Still present at last successful fetch (seen == prevSeenAt): no repeat.
  const nnStill = mod.newNotifiable([{id:'OLD'}], {'OLD':5*hour}, 5*hour, hour).length;
  // Never seen before: notifies.
  const nnNew = mod.newNotifiable([{id:'NEW'}], nn, 5*hour, hour).map(r => r.id).join(',');
  // Missing from fetches for >= cooldown, then back: notifies again.
  const nnBack = mod.newNotifiable([{id:'GONE'}], nn, 1000 + 2*hour, hour).length;
  // prevSeenAt unknown (shell reload): only unseen ids notify.
  const nnReload = mod.newNotifiable([{id:'OLD'},{id:'NEW'}], nn, 0, hour).map(r => r.id).join(',');

  // --- epssColor/epssLabel ---
  const ec1 = mod.epssColor('0.95');
  const ec2 = mod.epssColor('0');
  const el1 = mod.epssLabel('0.85');
  const el2 = mod.epssLabel('0');

  // --- nvdRow ---
  const nvd = mod.nvdRow({id:'CVE-2026-5000',severity:'Critical',score:9.8,description:'Bad',published:'2026-08-10'});
  const nvdType = nvd.type;
  const nvdScore = nvd.score;

  // --- ghsaRow ---
  const ghsaWithCve = mod.ghsaRow({id:'GHSA-aaaa-bbbb-cccc',cve_id:'CVE-2026-7000',severity:'high',summary:'Bad thing',published:'2026-08-11',score:8.1,package:'lodash',ecosystem:'npm',packageCount:1,references:['https://x']});
  const ghsaWithCveType = ghsaWithCve.type;
  const ghsaWithCveSeverity = ghsaWithCve.severity;
  const ghsaWithCveCve = mod.firstCve(ghsaWithCve);
  const ghsaWithCveDesc = ghsaWithCve.description;

  const ghsaNoCve = mod.ghsaRow({id:'GHSA-dddd-eeee-ffff',cve_id:'',severity:'critical',summary:'Other thing',published:'2026-08-12',package:'foo',ecosystem:'rust',packageCount:3,references:[]});
  const ghsaNoCveCve = mod.firstCve(ghsaNoCve);
  const ghsaNoCveDesc = ghsaNoCve.description;

  // --- mergeNvdAndGhsa ---
  const mergeNvd = [mod.nvdRow({id:'CVE-2026-8000',severity:'High',score:7.0,description:'D',published:'2026-08-01'})];
  const mergeGhsaDup = mod.ghsaRow({id:'GHSA-dup',cve_id:'CVE-2026-8000',severity:'high',summary:'dup',published:'2026-08-01',package:'p',ecosystem:'npm',packageCount:1,references:[]});
  const mergeGhsaNew = mod.ghsaRow({id:'GHSA-new',cve_id:'',severity:'high',summary:'new',published:'2026-08-02',package:'q',ecosystem:'npm',packageCount:1,references:[]});
  const merged = mod.mergeNvdAndGhsa(mergeNvd, [mergeGhsaDup, mergeGhsaNew]);
  const mergedIds = merged.map(function(r){return r.id}).sort().join(',');

  // --- trivyRow ---
  const trivyWithCve = mod.trivyRow({id:'CVE-2099-0099',image:'postgres:18',target:'postgres:18 (debian 12.5)',package:'openssl',installedVersion:'3.0.11-1',fixedVersion:'3.0.13-1',severity:'high',title:'openssl: test vuln',references:['https://x']});
  const trivyWithCveType = trivyWithCve.type;
  const trivyWithCveSeverity = trivyWithCve.severity;
  const trivyWithCveCve = mod.firstCve(trivyWithCve);
  const trivyWithCveUnfixed = trivyWithCve.unfixed;

  const trivyNoFix = mod.trivyRow({id:'GHSA-zzzz-yyyy-xxxx',image:'postgres:18',target:'t',package:'foo',installedVersion:'1.0',fixedVersion:'',severity:'critical',title:'no fix yet',references:[]});
  const trivyNoFixCve = mod.firstCve(trivyNoFix);
  const trivyNoFixUnfixed = trivyNoFix.unfixed;

  const trivyRowsFiltered = mod.trivyRows([trivyWithCve, mod.archRow({name:'X',severity:'High',packages:'p',fixed:'1.0',cves:['CVE-1'],date:'2026-01-01'})]);
  const trivyRowsFilteredCount = trivyRowsFiltered.length;

  // --- alertRow ---
  const alert = mod.alertRow({title:'NCSC-2026-0001 advisory',link:'https://example.com',date:'2026-08-15'});
  const alertType = alert.type;

  // --- archFixState ---
  const fixedRow = mod.archRow({name:'AVG-2',severity:'High',packages:'foo=1.0;bar=2.0',fixed:'3.0-1',cves:['CVE-2026-0030'],date:'2026-01-01'});
  const fixState = mod.archFixState(fixedRow);
  const unfixedRow = mod.archRow({name:'AVG-3',severity:'High',packages:'foo=1.0',fixed:'',unfixed:true,cves:['CVE-2026-0031'],date:'2026-01-01'});
  const noFixState = mod.archFixState(unfixedRow);
  const kevForFix = mod.kevRow({cveID:'CVE-2026-0032',vendorProject:'X',product:'Y',dateAdded:'2026-08-01'});
  const nonArchFixState = mod.archFixState(kevForFix);

  // --- fixableSummary ---
  const fixSumRows = [fixedRow, unfixedRow, kevForFix,
    mod.archRow({name:'AVG-4',severity:'Low',packages:'baz=1.0',fixed:'2.0-1',cves:['CVE-2026-0033'],date:'2026-01-01'})];
  const fixSum = mod.fixableSummary(fixSumRows);

  // --- parsePackageList ---
  const pkgList = mod.parsePackageList('foo 1.0-1\nbar-bin 2.3.4-1\n\nbaz 5.6.7-2\n');
  const pkgNames = pkgList.map(function(p){return p.name}).join(',');
  const pkgVersions = pkgList.map(function(p){return p.version}).join(',');
  const pkgCount = pkgList.length;
  const sortedNames = mod.sortByName([{name:'zeta'},{name:'alpha'},{name:'Middle'}]).map(function(p){return p.name}).join(',');

  // --- parseFlatpakList ---
  const flatpakList = mod.parseFlatpakList('org.mozilla.firefox\t130.0\ncom.spotify.Client\t1.2.3\n\norg.no.version\t\n');
  const flatpakNames = flatpakList.map(function(p){return p.name}).join(',');
  const flatpakVersions = flatpakList.map(function(p){return p.version}).join(',');
  const flatpakCount = flatpakList.length;

  // --- foreignPackages (AUR + Flatpak merge) ---
  const foreignMerged = mod.foreignPackages(
    [{name:'yay-bin', version:'12.3-1'}],
    [{name:'org.mozilla.firefox', version:'130.0'}]
  );
  const foreignSources = foreignMerged.map(function(p){return p.source}).sort().join(',');
  const foreignSorted = foreignMerged.map(function(p){return p.name}).join(',');
  const foreignEmptyBoth = mod.foreignPackages([], []).length;

  // --- watchlist ---
  const watchRow = mod.archRow({name:'AVG-99',severity:'Low',packages:'p',fixed:'1.0',cves:['CVE-2026-9999'],date:'2026-01-01'});
  const watchlist = ['CVE-2026-9999'];
  const isWatchedTrue = mod.isWatched(watchRow, watchlist);
  const isWatchedFalse = mod.isWatched(watchRow, []);
  const thresholdRows = [watchRow, mod.archRow({name:'AVG-98',severity:'Low',packages:'q',fixed:'1.0',cves:['CVE-2026-9998'],date:'2026-01-01'})];
  const filteredKeptIds = mod.filterByThresholdOrWatched(thresholdRows, 'High', watchlist).map(function(r){return r.id}).join(',');

  // --- dismiss ---
  const dismissRow = mod.archRow({name:'AVG-97',severity:'Critical',packages:'r',fixed:'1.0',cves:['CVE-2026-9997'],date:'2026-01-01'});
  const dismissedList = ['CVE-2026-9997'];
  const isDismissedTrue = mod.isDismissed(dismissRow, dismissedList);
  const isDismissedFalse = mod.isDismissed(dismissRow, []);
  const dismissKeptIds = mod.filterOutDismissed([dismissRow, watchRow], dismissedList).map(function(r){return r.id}).join(',');
  // Dismissal wins even over a row kept only because it's watchlisted:
  // watchRow is Low severity but survives a Critical threshold via the
  // watchlist override, then gets removed by dismissal on top of that.
  const dismissAfterWatchOverride = mod.filterOutDismissed(
    mod.filterByThresholdOrWatched([watchRow], 'Critical', watchlist),
    watchlist
  ).length === 0;

  // --- search ---
  const searchRow = mod.archRow({name:'AVG-96',severity:'High',packages:'openssl=3.0',fixed:'3.1',cves:['CVE-2026-9996'],date:'2026-01-01'});
  const searchMatchId = mod.matchesSearch(searchRow, 'AVG-96');
  const searchMatchPkg = mod.matchesSearch(searchRow, 'openssl');
  const searchMatchCase = mod.matchesSearch(searchRow, 'OPENSSL');
  const searchNoMatch = mod.matchesSearch(searchRow, 'nginx');
  const searchEmptyQueryMatches = mod.matchesSearch(searchRow, '');
  const searchAurPackage = mod.matchesSearch({name:'yay-bin', version:'12.3.5-1'}, 'yay');
  const searchFilteredIds = mod.filterBySearch([searchRow, watchRow], 'openssl').map(function(r){return r.id}).join(',');
  const searchFilteredEmptyQuery = mod.filterBySearch([searchRow, watchRow], '').length;

  // --- riskScore ---
  const riskPlain = mod.riskScore(mod.archRow({name:'AVG-90',severity:'Low',packages:'p',fixed:'1.0',cves:['CVE-2026-9990'],date:'2026-01-01'}));
  const riskKevOnly = mod.riskScore(mod.kevRow({cveID:'CVE-2026-9991',vendorProject:'X',product:'Y',dateAdded:'2026-01-01'}));
  const riskKevRansom = mod.riskScore(mod.kevRow({cveID:'CVE-2026-9992',vendorProject:'X',product:'Y',dateAdded:'2026-01-01',knownRansomwareCampaignUse:'Known'}));
  const riskExploitOnly = (function() {
    var r = mod.archRow({name:'AVG-91',severity:'High',packages:'q',fixed:'1.0',cves:['CVE-2026-9993'],date:'2026-01-01'});
    r.exploitTitles = ['Some PoC'];
    return mod.riskScore(r);
  })();
  const riskHighEpss = (function() {
    var r = mod.archRow({name:'AVG-92',severity:'High',packages:'r',fixed:'1.0',cves:['CVE-2026-9994'],date:'2026-01-01'});
    r.epss = '0.6';
    return mod.riskScore(r);
  })();
  const riskExploitPlusEpss = (function() {
    var r = mod.archRow({name:'AVG-93',severity:'High',packages:'s',fixed:'1.0',cves:['CVE-2026-9995'],date:'2026-01-01'});
    r.exploitTitles = ['Some PoC'];
    r.epss = '0.15';
    return mod.riskScore(r);
  })();
  const riskNullRow = mod.riskScore(null);

  // --- trend history ---
  var hist = [];
  hist = mod.appendHistoryPoint(hist, {t:'2026-01-01T00:00:00Z', badgeCount:1, kevCount:2}, 3);
  hist = mod.appendHistoryPoint(hist, {t:'2026-01-02T00:00:00Z', badgeCount:2, kevCount:3}, 3);
  hist = mod.appendHistoryPoint(hist, {t:'2026-01-03T00:00:00Z', badgeCount:3, kevCount:4}, 3);
  hist = mod.appendHistoryPoint(hist, {t:'2026-01-04T00:00:00Z', badgeCount:4, kevCount:5}, 3);
  const histLen = hist.length;
  const histFirstBadge = hist[0].badgeCount;

  const sparkFlat = mod.sparklinePoints([{badgeCount:5},{badgeCount:5}], 100, 20, 2);
  const sparkFlatYsMatch = sparkFlat.length === 2 && sparkFlat[0].y === sparkFlat[1].y;
  const sparkRange = mod.sparklinePoints([{badgeCount:0},{badgeCount:10}], 100, 20, 2);
  const sparkRangeMonotonic = sparkRange[1].x > sparkRange[0].x;
  const sparkEmptyLen = mod.sparklinePoints([], 100, 20, 2).length;

  // --- do-not-disturb ---
  const dndSameDayIn = mod.isWithinDnd('09:00', '17:00', new Date(2026,0,1,12,0));
  const dndSameDayOut = mod.isWithinDnd('09:00', '17:00', new Date(2026,0,1,20,0));
  const dndOvernightLateIn = mod.isWithinDnd('22:00', '07:00', new Date(2026,0,1,23,0));
  const dndOvernightEarlyIn = mod.isWithinDnd('22:00', '07:00', new Date(2026,0,1,3,0));
  const dndOvernightOut = mod.isWithinDnd('22:00', '07:00', new Date(2026,0,1,12,0));
  const dndBadInput = mod.isWithinDnd('bad', '07:00', new Date(2026,0,1,23,0));

  // --- osvRow ---
  const osv = mod.osvRow({id:'GHSA-xxxx',ecosystem:'npm',package:'lodash',version:'4.17.15',summary:'ReDoS',severity:'MEDIUM',references:['https://x'],aliases:['CVE-2020-28500']});
  const osvType = osv.type;
  const osvCve = mod.firstCve(osv);
  const osvNoAliasRow = mod.osvRow({id:'GHSA-yyyy',ecosystem:'PyPI',package:'foo',version:'1.0',summary:'S',severity:'HIGH',references:[],aliases:[]});
  const osvNoAliasCve = mod.firstCve(osvNoAliasRow);

  // --- Array.isArray regression: rows read back through a QML ListView's
  // modelData marshal nested arrays into an array-like (has .length, is
  // indexable) that is NOT a real JS Array — Array.isArray() on it is
  // false. firstCve()/hasExploit() must still work via duck-typing.
  // `arguments` is a real-world example of exactly this kind of object.
  const arrayLike = (function() { return arguments; })('CVE-2026-4242');
  const isArrayLikeRealArray = Array.isArray(arrayLike);
  const duckTypedCve = mod.firstCve({cves: arrayLike});
  const duckTypedExploit = mod.hasExploit({exploitTitles: (function() { return arguments; })('t1')});

  // --- buildRows with 7 sources ---
  const allRows = mod.buildRows(
    {advisories:[{name:'A1',severity:'High',packages:'p',fixed:'1.0',issues:['CVE-1'],date:'2026-01-01'}]},
    {vulnerabilities:[{cveID:'CVE-2',vendorProject:'X',product:'Y',vulnerabilityName:'Z',dateAdded:'2026-08-01'}]},
    {cves:[{id:'CVE-3',severity:'High',score:7.5,description:'D',published:'2026-08-10'}]},
    {advisories:[{title:'Alert 1',link:'https://l',date:'2026-08-12'}]},
    {findings:[{id:'GHSA-zzzz',ecosystem:'npm',package:'p',version:'1.0',summary:'s',severity:'HIGH',references:[],aliases:[]}]},
    {advisories:[{id:'GHSA-yyyy',cve_id:'',severity:'high',summary:'s2',published:'2026-08-13',package:'q',ecosystem:'npm',packageCount:1,references:[]}]},
    {findings:[{id:'CVE-2099-0001',image:'img:latest',target:'t',package:'p',installedVersion:'1.0',fixedVersion:'2.0',severity:'HIGH',title:'t',references:[]}]}
  );
  const rowTypes = allRows.map(function(r){return r.type}).sort().join(',');

  console.log(JSON.stringify({
    ransomware1: r1.ransomware, ransomware2: r2.ransomware, ransomware3: r3.ransomware,
    installed1: r4.installed !== undefined, installed2: r5.installed === false,
    epss1: epss1, epss2: epss2,
    exploit1: exploit1,
    installed3: installed1, installed4: installed2,
    recentCount: recent.length,
    seen1: seen1, seen2: seen2,
    nnStill: nnStill, nnNew: nnNew, nnBack: nnBack, nnReload: nnReload,
    ec1: ec1, ec2: ec2, el1: el1, el2: el2,
    nvdType: nvdType, nvdScore: nvdScore,
    alertType: alertType,
    rowTypes: rowTypes,
    fixCommand: fixState ? fixState.command : null,
    fixPackages: fixState ? fixState.packages : null,
    fixVersion: fixState ? fixState.version : null,
    noFixState: noFixState,
    nonArchFixState: nonArchFixState,
    pkgNames: pkgNames,
    pkgVersions: pkgVersions,
    pkgCount: pkgCount,
    sortedNames: sortedNames,
    ghsaWithCveType: ghsaWithCveType, ghsaWithCveSeverity: ghsaWithCveSeverity,
    ghsaWithCveCve: ghsaWithCveCve, ghsaWithCveDesc: ghsaWithCveDesc,
    ghsaNoCveCve: ghsaNoCveCve, ghsaNoCveDesc: ghsaNoCveDesc,
    mergedIds: mergedIds,
    trivyWithCveType: trivyWithCveType, trivyWithCveSeverity: trivyWithCveSeverity,
    trivyWithCveCve: trivyWithCveCve, trivyWithCveUnfixed: trivyWithCveUnfixed,
    trivyNoFixCve: trivyNoFixCve, trivyNoFixUnfixed: trivyNoFixUnfixed,
    trivyRowsFilteredCount: trivyRowsFilteredCount,
    searchMatchId: searchMatchId, searchMatchPkg: searchMatchPkg, searchMatchCase: searchMatchCase,
    searchNoMatch: searchNoMatch, searchEmptyQueryMatches: searchEmptyQueryMatches,
    searchAurPackage: searchAurPackage, searchFilteredIds: searchFilteredIds,
    searchFilteredEmptyQuery: searchFilteredEmptyQuery,
    riskPlainTier: riskPlain.tier, riskKevOnlyTier: riskKevOnly.tier,
    riskKevRansomTier: riskKevRansom.tier, riskExploitOnlyTier: riskExploitOnly.tier,
    riskHighEpssTier: riskHighEpss.tier, riskExploitPlusEpssTier: riskExploitPlusEpss.tier,
    riskKevOnlyReasons: riskKevOnly.reasons.length, riskNullRowTier: riskNullRow.tier,
    flatpakNames: flatpakNames, flatpakVersions: flatpakVersions, flatpakCount: flatpakCount,
    foreignSources: foreignSources, foreignSorted: foreignSorted, foreignEmptyBoth: foreignEmptyBoth,
    isWatchedTrue: isWatchedTrue, isWatchedFalse: isWatchedFalse,
    isDismissedTrue: isDismissedTrue, isDismissedFalse: isDismissedFalse,
    dismissKeptIds: dismissKeptIds, dismissAfterWatchOverride: dismissAfterWatchOverride,
    filteredKeptIds: filteredKeptIds,
    histLen: histLen, histFirstBadge: histFirstBadge,
    sparkFlatYsMatch: sparkFlatYsMatch, sparkRangeMonotonic: sparkRangeMonotonic, sparkEmptyLen: sparkEmptyLen,
    dndSameDayIn: dndSameDayIn, dndSameDayOut: dndSameDayOut,
    dndOvernightLateIn: dndOvernightLateIn, dndOvernightEarlyIn: dndOvernightEarlyIn, dndOvernightOut: dndOvernightOut,
    dndBadInput: dndBadInput,
    osvType: osvType, osvCve: osvCve, osvNoAliasCve: osvNoAliasCve,
    isArrayLikeRealArray: isArrayLikeRealArray, duckTypedCve: duckTypedCve, duckTypedExploit: duckTypedExploit,
    kevMatches: kevMatches, ucSplit: ucSplit, safeOut: safeOut, crashes: crashes, states: states, fixMerged: fixMerged,
    fixSumFixable: fixSum.fixable, fixSumTotal: fixSum.total
  }));
" "$ROOT/SentryModel.js" 2>/dev/null)

if [[ -n $model_test ]]; then
  t "SentryModel.kevRow: ransomware Known=true" \
    jq -e '.ransomware1 == true' <<<"$model_test"
  t "SentryModel.kevRow: ransomware Unknown=false" \
    jq -e '.ransomware2 == false' <<<"$model_test"
  t "SentryModel.kevRow: ransomware missing=false" \
    jq -e '.ransomware3 == false' <<<"$model_test"
  t "SentryModel.kevRow: installed field present" \
    jq -e '.installed1 == true' <<<"$model_test"
  t "SentryModel.epssMerge: scores applied to rows" \
    jq -e '.epss1 == "0.95" and .epss2 == "0.10"' <<<"$model_test"
  t "SentryModel.exploitMerge: exploit titles applied" \
    jq -e '.exploit1 == 2' <<<"$model_test"
  t "SentryModel.installMerge: fuzzy match finds acme-widget" \
    jq -e '.installed3 == true' <<<"$model_test"
  t "SentryModel.installMerge: no false positive on short vendor" \
    jq -e '.installed4 == false' <<<"$model_test"
  t "SentryModel.installMerge: whole-name matches only" \
    jq -e '.kevMatches == "false,false,true,true,true,true"' <<<"$model_test"
  t "SentryModel: unconfirmed rows stay out of notifications and fix counts" \
    jq -e '.ucSplit == "0/1/0"' <<<"$model_test"
  t "SentryModel.fixMerge: a row goes only when every CVE is patched" \
    jq -e '.fixMerged == "1/0/false/CVE-1:p:0.9 CVE-2:p:0.9 CVE-1:sudo"' <<<"$model_test"
  t "SentryModel: bad feed entries never crash the panel data" jq -e '.crashes == 0' <<<"$model_test"
  t "SentryModel.safeText: no markup survives, length is limited" \
    jq -e '(.safeOut | test("[<>]") | not) and (.safeOut | endswith("||abc"))' <<<"$model_test"
  t "SentryModel.sourceState: error, stale, partial, ok" \
    jq -e '.states == "error,stale,partial,ok"' <<<"$model_test"
  t "SentryModel.kevRecentFilter: excludes old entries" \
    jq -e '.recentCount == 1' <<<"$model_test"
  t "SentryModel.markAllSeen: marks all ids" \
    jq -e '.seen1 == true and .seen2 == true' <<<"$model_test"
  t "SentryModel.newNotifiable: still-present item not re-notified" \
    jq -e '.nnStill == 0' <<<"$model_test"
  t "SentryModel.newNotifiable: unseen item notifies" \
    jq -e '.nnNew == "NEW"' <<<"$model_test"
  t "SentryModel.newNotifiable: item back after cooldown gap notifies" \
    jq -e '.nnBack == 1' <<<"$model_test"
  t "SentryModel.newNotifiable: after reload only unseen ids notify" \
    jq -e '.nnReload == "NEW"' <<<"$model_test"
  t "SentryModel.epssColor: red for >= 0.9" \
    jq -e '.ec1 == "#e5484d"' <<<"$model_test"
  t "SentryModel.epssColor: empty for 0" \
    jq -e '.ec2 == ""' <<<"$model_test"
  t "SentryModel.epssLabel: shows percentage" \
    jq -e '.el1 == "85%"' <<<"$model_test"
  t "SentryModel.epssLabel: empty for 0" \
    jq -e '.el2 == ""' <<<"$model_test"
  t "SentryModel.nvdRow: type is nvd" \
    jq -e '.nvdType == "nvd"' <<<"$model_test"
  t "SentryModel.nvdRow: preserves score" \
    jq -e '.nvdScore == 9.8' <<<"$model_test"
  t "SentryModel.ghsaRow: type is ghsa" \
    jq -e '.ghsaWithCveType == "ghsa"' <<<"$model_test"
  t "SentryModel.ghsaRow: severity uppercased" \
    jq -e '.ghsaWithCveSeverity == "HIGH"' <<<"$model_test"
  t "SentryModel.ghsaRow: firstCve picks up cve_id when present" \
    jq -e '.ghsaWithCveCve == "CVE-2026-7000"' <<<"$model_test"
  t "SentryModel.ghsaRow: description carries an ecosystem/package tag" \
    jq -e '.ghsaWithCveDesc | contains("[npm · lodash]")' <<<"$model_test"
  t "SentryModel.ghsaRow: firstCve empty when cve_id is blank" \
    jq -e '.ghsaNoCveCve == ""' <<<"$model_test"
  t "SentryModel.ghsaRow: '\''+N more'\'' suffix for multi-package advisories" \
    jq -e '.ghsaNoCveDesc | contains("+2 more")' <<<"$model_test"
  t "SentryModel.mergeNvdAndGhsa: drops a GHSA entry duplicating an NVD CVE" \
    jq -e '.mergedIds == "CVE-2026-8000,GHSA-new"' <<<"$model_test"
  t "SentryModel.matchesSearch: matches on id" \
    jq -e '.searchMatchId == true' <<<"$model_test"
  t "SentryModel.matchesSearch: matches on packages" \
    jq -e '.searchMatchPkg == true' <<<"$model_test"
  t "SentryModel.matchesSearch: case-insensitive" \
    jq -e '.searchMatchCase == true' <<<"$model_test"
  t "SentryModel.matchesSearch: false when nothing matches" \
    jq -e '.searchNoMatch == false' <<<"$model_test"
  t "SentryModel.matchesSearch: empty query always matches" \
    jq -e '.searchEmptyQueryMatches == true' <<<"$model_test"
  t "SentryModel.matchesSearch: works on plain AUR {name,version} objects" \
    jq -e '.searchAurPackage == true' <<<"$model_test"
  t "SentryModel.filterBySearch: keeps only the matching row" \
    jq -e '.searchFilteredIds == "AVG-96"' <<<"$model_test"
  t "SentryModel.filterBySearch: empty query keeps everything" \
    jq -e '.searchFilteredEmptyQuery == 2' <<<"$model_test"
  t "SentryModel.riskScore: plain low-severity row is LOW" \
    jq -e '.riskPlainTier == "LOW"' <<<"$model_test"
  t "SentryModel.riskScore: KEV membership alone is HIGH" \
    jq -e '.riskKevOnlyTier == "HIGH"' <<<"$model_test"
  t "SentryModel.riskScore: KEV + ransomware is CRITICAL" \
    jq -e '.riskKevRansomTier == "CRITICAL"' <<<"$model_test"
  t "SentryModel.riskScore: public exploit alone is ELEVATED" \
    jq -e '.riskExploitOnlyTier == "ELEVATED"' <<<"$model_test"
  t "SentryModel.riskScore: high EPSS alone is ELEVATED" \
    jq -e '.riskHighEpssTier == "ELEVATED"' <<<"$model_test"
  t "SentryModel.riskScore: exploit + moderate EPSS combine to HIGH" \
    jq -e '.riskExploitPlusEpssTier == "HIGH"' <<<"$model_test"
  t "SentryModel.riskScore: reasons list is non-empty when points > 0" \
    jq -e '.riskKevOnlyReasons > 0' <<<"$model_test"
  t "SentryModel.riskScore: null row is LOW with no crash" \
    jq -e '.riskNullRowTier == "LOW"' <<<"$model_test"
  t "SentryModel.parseFlatpakList: parses names" \
    jq -e '.flatpakNames == "org.mozilla.firefox,com.spotify.Client,org.no.version"' <<<"$model_test"
  t "SentryModel.parseFlatpakList: parses versions, missing version is empty not dropped" \
    jq -e '.flatpakVersions == "130.0,1.2.3,"' <<<"$model_test"
  t "SentryModel.parseFlatpakList: skips the blank line" \
    jq -e '.flatpakCount == 3' <<<"$model_test"
  t "SentryModel.foreignPackages: tags each entry with its source" \
    jq -e '.foreignSources == "AUR,Flatpak"' <<<"$model_test"
  t "SentryModel.foreignPackages: AUR and Flatpak entries sorted together by name" \
    jq -e '.foreignSorted == "org.mozilla.firefox,yay-bin"' <<<"$model_test"
  t "SentryModel.foreignPackages: empty when both sources are empty" \
    jq -e '.foreignEmptyBoth == 0' <<<"$model_test"
  t "SentryModel.alertRow: type is alert" \
    jq -e '.alertType == "alert"' <<<"$model_test"
  t "SentryModel.buildRows: 7 source types" \
    jq -e '.rowTypes == "alert,arch,ghsa,kev,nvd,osv,trivy"' <<<"$model_test"
  t "SentryModel.trivyRow: type is trivy" \
    jq -e '.trivyWithCveType == "trivy"' <<<"$model_test"
  t "SentryModel.trivyRow: severity uppercased" \
    jq -e '.trivyWithCveSeverity == "HIGH"' <<<"$model_test"
  t "SentryModel.trivyRow: firstCve picks up a real CVE id" \
    jq -e '.trivyWithCveCve == "CVE-2099-0099"' <<<"$model_test"
  t "SentryModel.trivyRow: unfixed is false when a fixedVersion is present" \
    jq -e '.trivyWithCveUnfixed == false' <<<"$model_test"
  t "SentryModel.trivyRow: a non-CVE id (e.g. GHSA) is not treated as a CVE" \
    jq -e '.trivyNoFixCve == ""' <<<"$model_test"
  t "SentryModel.trivyRow: unfixed is true when fixedVersion is empty" \
    jq -e '.trivyNoFixUnfixed == true' <<<"$model_test"
  t "SentryModel.trivyRows: filters to only trivy-type rows" \
    jq -e '.trivyRowsFilteredCount == 1' <<<"$model_test"
  t "SentryModel.osvRow: type is osv" \
    jq -e '.osvType == "osv"' <<<"$model_test"
  t "SentryModel.osvRow: firstCve picks up a CVE alias when present" \
    jq -e '.osvCve == "CVE-2020-28500"' <<<"$model_test"
  t "SentryModel.osvRow: firstCve is empty when there is no CVE alias" \
    jq -e '.osvNoAliasCve == ""' <<<"$model_test"
  t "regression: 'arguments' is array-like but not Array.isArray" \
    jq -e '.isArrayLikeRealArray == false' <<<"$model_test"
  t "regression: firstCve works on a non-Array.isArray array-like (ListView modelData shape)" \
    jq -e '.duckTypedCve == "CVE-2026-4242"' <<<"$model_test"
  t "regression: hasExploit works on a non-Array.isArray array-like" \
    jq -e '.duckTypedExploit == true' <<<"$model_test"
  t "SentryModel.archFixState: command is always full-system update" \
    jq -e '.fixCommand == "sudo pacman -Syu"' <<<"$model_test"
  t "SentryModel.archFixState: packages passed through unmodified" \
    jq -e '.fixPackages == "foo=1.0;bar=2.0"' <<<"$model_test"
  t "SentryModel.archFixState: version passed through unmodified" \
    jq -e '.fixVersion == "3.0-1"' <<<"$model_test"
  t "SentryModel.archFixState: null when advisory has no fix released" \
    jq -e '.noFixState == null' <<<"$model_test"
  t "SentryModel.fixableSummary: counts only fixed, non-unfixed arch rows" \
    jq -e '.fixSumFixable == 2' <<<"$model_test"
  t "SentryModel.fixableSummary: total excludes non-arch rows" \
    jq -e '.fixSumTotal == 3' <<<"$model_test"
  t "SentryModel.archFixState: null for non-arch row types" \
    jq -e '.nonArchFixState == null' <<<"$model_test"
  t "SentryModel.parsePackageList: parses multiple valid lines" \
    jq -e '.pkgNames == "foo,bar-bin,baz"' <<<"$model_test"
  t "SentryModel.parsePackageList: preserves versions in order" \
    jq -e '.pkgVersions == "1.0-1,2.3.4-1,5.6.7-2"' <<<"$model_test"
  t "SentryModel.parsePackageList: skips the blank line" \
    jq -e '.pkgCount == 3' <<<"$model_test"
  t "SentryModel.sortByName: case-insensitive alphabetical order" \
    jq -e '.sortedNames == "alpha,Middle,zeta"' <<<"$model_test"
  t "SentryModel.isWatched: true when CVE is in the watchlist" \
    jq -e '.isWatchedTrue == true' <<<"$model_test"
  t "SentryModel.isWatched: false for an empty watchlist" \
    jq -e '.isWatchedFalse == false' <<<"$model_test"
  t "SentryModel.isDismissed: true when CVE is in the dismissed list" \
    jq -e '.isDismissedTrue == true' <<<"$model_test"
  t "SentryModel.isDismissed: false for an empty dismissed list" \
    jq -e '.isDismissedFalse == false' <<<"$model_test"
  t "SentryModel.filterOutDismissed: drops the dismissed row, keeps the other" \
    jq -e '.dismissKeptIds == "AVG-99"' <<<"$model_test"
  t "SentryModel.filterOutDismissed: dismissal overrides a watchlist-kept row" \
    jq -e '.dismissAfterWatchOverride == true' <<<"$model_test"
  t "SentryModel.filterByThresholdOrWatched: keeps a watched row below threshold" \
    jq -e '.filteredKeptIds == "AVG-99"' <<<"$model_test"
  t "SentryModel.appendHistoryPoint: caps length at maxPoints" \
    jq -e '.histLen == 3' <<<"$model_test"
  t "SentryModel.appendHistoryPoint: drops oldest point first" \
    jq -e '.histFirstBadge == 2' <<<"$model_test"
  t "SentryModel.sparklinePoints: flat series renders equal y values" \
    jq -e '.sparkFlatYsMatch == true' <<<"$model_test"
  t "SentryModel.sparklinePoints: x increases across points" \
    jq -e '.sparkRangeMonotonic == true' <<<"$model_test"
  t "SentryModel.sparklinePoints: empty history yields no points" \
    jq -e '.sparkEmptyLen == 0' <<<"$model_test"
  t "SentryModel.isWithinDnd: same-day window matches inside" \
    jq -e '.dndSameDayIn == true' <<<"$model_test"
  t "SentryModel.isWithinDnd: same-day window excludes outside" \
    jq -e '.dndSameDayOut == false' <<<"$model_test"
  t "SentryModel.isWithinDnd: overnight window matches late evening" \
    jq -e '.dndOvernightLateIn == true' <<<"$model_test"
  t "SentryModel.isWithinDnd: overnight window matches early morning" \
    jq -e '.dndOvernightEarlyIn == true' <<<"$model_test"
  t "SentryModel.isWithinDnd: overnight window excludes midday" \
    jq -e '.dndOvernightOut == false' <<<"$model_test"
  t "SentryModel.isWithinDnd: malformed time input fails open (false)" \
    jq -e '.dndBadInput == false' <<<"$model_test"
elif command -v node >/dev/null; then
  t "SentryModel.js tests run without crashing" false
else
  echo "  SKIP  SentryModel.js (node unavailable)"
fi

unset XDG_RUNTIME_DIR PATH FAKE_INSTALLED SENTRY_TEST_PACMAN
export XDG_RUNTIME_DIR="$old_runtime"
export PATH="$old_path"
export FAKE_INSTALLED="$old_fake"

echo
echo "== cve-fetch live =="

if curl -fsS --max-time 8 -o /dev/null "https://cveawg.mitre.org/api/cve/CVE-2024-6387" 2>/dev/null; then
  cve_out=$(./cve-fetch CVE-2024-6387)
  cve_json=$(jq -c . <<<"$cve_out")
  t "cve-fetch returns a real CVE with description and id" \
    jq -e '.ok == true and .id == "CVE-2024-6387" and (.description | length > 20)' <<<"$cve_json"
else
  echo "  SKIP  cve-fetch live (cve.org unreachable)"
fi

cve_bad=$(./cve-fetch "NOT-A-CVE")
cve_bad_json=$(jq -c . <<<"$cve_bad")
t "cve-fetch returns an error object for an unknown id" \
  jq -e '.ok == false and (.error | length > 0)' <<<"$cve_bad_json"

echo
echo "== epss-fetch live =="

if curl -fsS --max-time 8 -o /dev/null "https://api.first.org/data/v1/epss?cve=CVE-2024-6387" 2>/dev/null; then
  epss_out=$(./epss-fetch CVE-2024-6387 CVE-2024-3094)
  epss_json=$(jq -c . <<<"$epss_out")
  t "epss-fetch returns scores for two CVEs" \
    jq -e '.ok == true and .count == 2' <<<"$epss_json"
  t "epss-fetch score has epss and percentile" \
    jq -e '.scores["CVE-2024-6387"] | (.epss | length > 0) and (.percentile | length > 0)' <<<"$epss_json"
else
  echo "  SKIP  epss-fetch live (FIRST.org unreachable)"
fi

t "epss-fetch returns error for bad CVE format" \
  bash -c 'out=$(./epss-fetch "NOT-A-CVE"); echo "$out" | jq -e ".ok == false"'

echo
echo "== exploitdb-fetch live =="

if curl -fsS --max-time 12 -o /dev/null "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv" 2>/dev/null; then
  edb_out=$(./exploitdb-fetch CVE-2024-6387)
  edb_json=$(jq -c . <<<"$edb_out")
  t "exploitdb-fetch finds OpenSSH exploit for CVE-2024-6387" \
    jq -e '.ok == true and (.matches["CVE-2024-6387"] | length > 0)' <<<"$edb_json"
else
  echo "  SKIP  exploitdb-fetch live (ExploitDB unreachable)"
fi

echo
echo "== osv-fetch =="

env4=$(new_env)
mkdir -p "$env4/bin" "$env4/cache/omarchy-cyber-sentry"

cat >"$env4/bin/fake-npm" <<'EOF'
#!/bin/bash
echo '{"dependencies":{"lodash":{"version":"4.17.15"}}}'
EOF
chmod +x "$env4/bin/fake-npm"

export XDG_RUNTIME_DIR="$env4/cache"
export SENTRY_TEST_NPM="$env4/bin/fake-npm"
export SENTRY_TEST_PIP=/nonexistent
export SENTRY_TEST_CARGO=/nonexistent
export SENTRY_TEST_GO=/nonexistent
export SENTRY_TEST_MISE_DIR=/nonexistent

osv_out=$(./osv-fetch --force 2>&1)
osv_json=$(jq -c . <<<"$osv_out" 2>/dev/null || echo "{}")

t "osv-fetch scans exactly the one fake-npm global package" \
  jq -e '.scanned == 1' <<<"$osv_json"
t "osv-fetch finds real OSV vulnerabilities for lodash 4.17.15" \
  jq -e '.ok == true and (.count > 0)' <<<"$osv_json"
t "osv-fetch finding carries ecosystem, package, version, severity" \
  jq -e '.findings[0] | (.ecosystem == "npm") and (.package == "lodash") and (.version == "4.17.15") and (.severity | length > 0)' <<<"$osv_json"
t "osv-fetch normalizes OSV's MODERATE severity to MEDIUM" \
  jq -e '[.findings[] | select(.id == "GHSA-29mw-wpgm-hmr9")][0].severity == "MEDIUM"' <<<"$osv_json"
t "osv-fetch surfaces the CVE alias for watchlist/EPSS enrichment" \
  jq -e '[.findings[] | select(.id == "GHSA-29mw-wpgm-hmr9")][0].aliases | index("CVE-2020-28500") != null' <<<"$osv_json"

# All four ecosystem tools absent: not an error, just nothing scanned.
env5=$(new_env)
mkdir -p "$env5/cache/omarchy-cyber-sentry"
export XDG_RUNTIME_DIR="$env5/cache"
export SENTRY_TEST_NPM=/nonexistent
export SENTRY_TEST_PIP=/nonexistent
export SENTRY_TEST_CARGO=/nonexistent
export SENTRY_TEST_GO=/nonexistent
export SENTRY_TEST_MISE_DIR=/nonexistent

osv_empty_out=$(./osv-fetch --force 2>&1)
osv_empty_json=$(jq -c . <<<"$osv_empty_out" 2>/dev/null || echo "{}")
t "osv-fetch with no ecosystem tools present is ok:true with 0 scanned, not an error" \
  jq -e '.ok == true and .scanned == 0 and .count == 0' <<<"$osv_empty_json"

# mise-managed installs are read from disk; alias symlinks are not re-read.
env5b=$(new_env)
mkdir -p "$env5b/cache" "$env5b/mise/node/1.0.0/lib/node_modules/lodash" \
  "$env5b/mise/python/3.0.0/lib/python3.0/site-packages/requests-2.0.0.dist-info"
echo '{"name":"lodash","version":"4.17.15"}' >"$env5b/mise/node/1.0.0/lib/node_modules/lodash/package.json"
printf 'Metadata-Version: 2.1\nName: requests\nVersion: 2.0.0\n' >"$env5b/mise/python/3.0.0/lib/python3.0/site-packages/requests-2.0.0.dist-info/METADATA"
ln -s 1.0.0 "$env5b/mise/node/latest"
export XDG_RUNTIME_DIR="$env5b/cache"
export SENTRY_TEST_MISE_DIR="$env5b/mise"
osv_mise=$(./osv-fetch --force 2>/dev/null)
t "osv-fetch scans mise packages once each" jq -e '.scanned == 2' <<<"$osv_mise"

# Offline must be an error when nothing is saved, or marked stale when it is.
export https_proxy=http://127.0.0.1:9
osv_stale=$(./osv-fetch --force 2>/dev/null)
t "osv-fetch offline with saved data is marked stale" jq -e '.ok == true and .stale == true' <<<"$osv_stale"
for src in osv ghsa nvd arch kev alerts; do
  env5c=$(new_env); export XDG_RUNTIME_DIR="$env5c"
  off=$(./$src-fetch 2>/dev/null)
  t "$src-fetch offline with nothing saved is an error" jq -e '.ok == false' <<<"$off"
done
unset https_proxy

unset SENTRY_TEST_NPM SENTRY_TEST_PIP SENTRY_TEST_CARGO SENTRY_TEST_GO SENTRY_TEST_MISE_DIR
export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== ghsa-fetch live =="

env6=$(new_env)
mkdir -p "$env6/cache/omarchy-cyber-sentry"
export XDG_RUNTIME_DIR="$env6/cache"

ghsa_out=$(./ghsa-fetch --force 2>&1)
ghsa_json=$(jq -c . <<<"$ghsa_out" 2>/dev/null || echo "{}")

t "ghsa-fetch returns ok:true with a non-trivial count" \
  jq -e '.ok == true and (.count > 50)' <<<"$ghsa_json"
t "ghsa-fetch advisories are deduplicated by id" \
  jq -e '(.advisories | length) == (.advisories | map(.id) | unique | length)' <<<"$ghsa_json"
t "ghsa-fetch advisory carries id, severity, summary, and published date" \
  jq -e '.advisories[0] | (.id | startswith("GHSA-")) and (.severity | length > 0) and (.summary | length > 0) and (.published | length > 0)' <<<"$ghsa_json"
t "ghsa-fetch includes at least one advisory with no CVE assigned" \
  jq -e '[.advisories[] | select(.cve_id == "")] | length > 0' <<<"$ghsa_json"
t "ghsa-fetch severity values are only high or critical" \
  jq -e '[.advisories[].severity] | unique | (. - ["high","critical"]) | length == 0' <<<"$ghsa_json"

export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== needrestart-fetch =="

env7=$(new_env)
mkdir -p "$env7/bin" "$env7/cache/omarchy-cyber-sentry"
export XDG_RUNTIME_DIR="$env7/cache"

# Absent: the real, unmocked path — SENTRY_TEST_NEEDRESTART unset, and this
# test machine genuinely has no needrestart installed, so this exercises
# the actual candidate-path lookup finding nothing, not just a forced case.
nr_absent_out=$(./needrestart-fetch --force 2>&1)
nr_absent_json=$(jq -c . <<<"$nr_absent_out" 2>/dev/null || echo "{}")
t "kernel check works without needrestart installed" \
  jq -e '.ok == true and .available == true and (.kernelStatus == "current" or .kernelStatus == "outdated")' <<<"$nr_absent_json"

mkdir -p "$env7/mod/1.0-arch1-1" "$env7/mod/2.0-1-other"
echo linux >"$env7/mod/1.0-arch1-1/pkgbase"; echo linux-other >"$env7/mod/2.0-1-other/pkgbase"
touch "$env7/mod/1.0-arch1-1/vmlinuz" "$env7/mod/2.0-1-other/vmlinuz"; echo 1.0-arch1-1 >"$env7/rel"
kstat() { SENTRY_TEST_OSRELEASE="$env7/rel" SENTRY_TEST_MODULES="$env7/mod" ./needrestart-fetch --force | jq -r .kernelStatus; }
t "kernel check ignores a newer kernel from another package" test "$(kstat)" = current
mkdir -p "$env7/mod/1.1-arch1-1"; echo linux >"$env7/mod/1.1-arch1-1/pkgbase"; touch "$env7/mod/1.1-arch1-1/vmlinuz"
t "kernel check sees a newer build of the running kernel" test "$(kstat)" = outdated
rm -r "$env7/mod/1.1-arch1-1" "$env7/mod/1.0-arch1-1"
t "kernel check sees that the running kernel was replaced" test "$(kstat)" = outdated

# --- fix-fetch, from saved answers only
fx=$(new_env); mocked_pacman "$fx"; mkdir -p "$fx/c"
echo '{"containers":{"cna":{"affected":[{"product":"demo","versions":[{"status":"affected","version":"0","lessThan":"2.0","versionType":"semver"}]}]}}}' >"$fx/c/cve-CVE-2026-0001.json"
echo null >"$fx/c/deb-CVE-2026-0001.json"; echo null >"$fx/c/nvd-CVE-2026-0001.json"
fixrun() { FAKE_INSTALLED="$1" SENTRY_TEST_PACMAN="$fx/bin/pacman" SENTRY_FIX_CACHE="$fx/c" https_proxy=http://127.0.0.1:9 ./fix-fetch "$2" | jq -r '.fixed | length'; }
t "fix-fetch: older than the fix is not patched" test "$(fixrun 'demo 1.9-1' CVE-2026-0001:demo:1.5-1)" = 0
t "fix-fetch: upgrading clears it at once" test "$(fixrun 'demo 2.0-1' CVE-2026-0001:demo:1.5-1)" = 1
t "fix-fetch: a fix older than Arch's affected version is not proof" test "$(fixrun 'demo 2.6-1' CVE-2026-0001:demo:2.5-1)" = 0
t "fix-fetch: no data is not proof" test "$(fixrun 'demo 9-1' CVE-2026-0002:demo:1.5-1)" = 0

cat >"$env7/bin/fake-needrestart-current" <<'EOF'
#!/bin/bash
echo "NEEDRESTART-VER: 3.6"
echo "NEEDRESTART-KSTA: 1"
EOF
chmod +x "$env7/bin/fake-needrestart-current"
nr_current_out=$(SENTRY_TEST_NEEDRESTART="$env7/bin/fake-needrestart-current" ./needrestart-fetch --force 2>&1)
nr_current_json=$(jq -c . <<<"$nr_current_out" 2>/dev/null || echo "{}")
t "needrestart-fetch: KSTA 1 maps to kernelStatus current" \
  jq -e '.available == true and .kernelStatus == "current"' <<<"$nr_current_json"

cat >"$env7/bin/fake-needrestart-outdated" <<'EOF'
#!/bin/bash
echo "NEEDRESTART-VER: 3.6"
echo "NEEDRESTART-KSTA: 2"
EOF
chmod +x "$env7/bin/fake-needrestart-outdated"
nr_outdated_out=$(SENTRY_TEST_NEEDRESTART="$env7/bin/fake-needrestart-outdated" ./needrestart-fetch --force 2>&1)
nr_outdated_json=$(jq -c . <<<"$nr_outdated_out" 2>/dev/null || echo "{}")
t "needrestart-fetch: KSTA 2 maps to kernelStatus outdated" \
  jq -e '.available == true and .kernelStatus == "outdated"' <<<"$nr_outdated_json"

cat >"$env7/bin/fake-needrestart-weird" <<'EOF'
#!/bin/bash
echo "NEEDRESTART-VER: 3.6"
echo "NEEDRESTART-KSTA: 3"
EOF
chmod +x "$env7/bin/fake-needrestart-weird"
nr_weird_out=$(SENTRY_TEST_NEEDRESTART="$env7/bin/fake-needrestart-weird" ./needrestart-fetch --force 2>&1)
nr_weird_json=$(jq -c . <<<"$nr_weird_out" 2>/dev/null || echo "{}")
t "needrestart-fetch: unrecognized KSTA code maps to kernelStatus unknown" \
  jq -e '.available == true and .kernelStatus == "unknown"' <<<"$nr_weird_json"

export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== trivy-fetch =="

env8=$(new_env)
mkdir -p "$env8/bin" "$env8/cache/omarchy-cyber-sentry"
export XDG_RUNTIME_DIR="$env8/cache"

# Absent: the real, unmocked path — SENTRY_TEST_TRIVY unset, and this test
# machine genuinely has no trivy installed, so this exercises the actual
# candidate-path lookup finding nothing, not just a forced case.
trivy_absent_out=$(./trivy-fetch --force 2>&1)
trivy_absent_json=$(jq -c . <<<"$trivy_absent_out" 2>/dev/null || echo "{}")
t "trivy-fetch: ok:true and available:false when trivy isn't installed" \
  jq -e '.ok == true and .available == false and .scanned == 0 and .count == 0' <<<"$trivy_absent_json"

cat >"$env8/bin/fake-trivy-no-runtime" <<'EOF'
#!/bin/bash
echo "should not be invoked" >&2
exit 1
EOF
chmod +x "$env8/bin/fake-trivy-no-runtime"
trivy_noruntime_out=$(SENTRY_TEST_TRIVY="$env8/bin/fake-trivy-no-runtime" SENTRY_TEST_DOCKER=/nonexistent SENTRY_TEST_PODMAN=/nonexistent ./trivy-fetch --force 2>&1)
trivy_noruntime_json=$(jq -c . <<<"$trivy_noruntime_out" 2>/dev/null || echo "{}")
t "trivy-fetch: trivy present but no container runtime is available:true, scanned:0" \
  jq -e '.ok == true and .available == true and .scanned == 0 and .count == 0' <<<"$trivy_noruntime_json"

cat >"$env8/bin/fake-docker" <<'EOF'
#!/bin/bash
if [[ $1 == images ]]; then
  echo "myapp:latest"
  echo "<none>:<none>"
  echo "postgres:16"
fi
EOF
chmod +x "$env8/bin/fake-docker"

cat >"$env8/bin/fake-trivy" <<'EOF'
#!/bin/bash
image=""
for a in "$@"; do image="$a"; done
if [[ $image == myapp:latest ]]; then
  cat <<'JSON'
{"Results":[{"Target":"myapp:latest (debian 12.5)","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-9999","PkgName":"libfoo","InstalledVersion":"1.2.3","FixedVersion":"1.2.4","Severity":"CRITICAL","Title":"libfoo heap overflow","References":["https://example.invalid/cve-2024-9999"]}]}]}
JSON
elif [[ $image == postgres:16 ]]; then
  cat <<'JSON'
{"Results":[{"Target":"postgres:16 (debian 12.5)","Vulnerabilities":[]}]}
JSON
fi
EOF
chmod +x "$env8/bin/fake-trivy"

trivy_scan_out=$(SENTRY_TEST_TRIVY="$env8/bin/fake-trivy" SENTRY_TEST_DOCKER="$env8/bin/fake-docker" ./trivy-fetch --force 2>&1)
trivy_scan_json=$(jq -c . <<<"$trivy_scan_out" 2>/dev/null || echo "{}")
t "trivy-fetch: scans enumerated images, skipping <none> tags" \
  jq -e '.ok == true and .available == true and .scanned == 2' <<<"$trivy_scan_json"
t "trivy-fetch: finding carries id, image, package, versions, severity" \
  jq -e '.findings[0] | (.id == "CVE-2024-9999") and (.image == "myapp:latest") and (.package == "libfoo") and (.installedVersion == "1.2.3") and (.fixedVersion == "1.2.4") and (.severity == "CRITICAL")' <<<"$trivy_scan_json"
t "trivy-fetch: an image with no vulnerabilities contributes nothing" \
  jq -e '[.findings[] | select(.image == "postgres:16")] | length == 0' <<<"$trivy_scan_json"

export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== alerts-fetch fixture =="

env3=$(new_env)
mkdir -p "$env3/cache/omarchy-cyber-sentry"

# Create a small RSS fixture
cat >"$env3/cache/omarchy-cyber-sentry/alerts-cache.xml" <<'XMLEOF'
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>NCSC Security Advisories</title>
    <item>
      <title>NCSC-2026-0001 [1.00] [M/H] Vulnerability in OpenSSL</title>
      <link>https://advisories.ncsc.nl/advisory?id=NCSC-2026-0001</link>
      <pubDate>Thu, 20 Aug 2026 08:47:27 +0000</pubDate>
      <description>OpenSSL has multiple vulnerabilities.</description>
    </item>
    <item>
      <title>NCSC-2026-0002 [1.00] [M/M] Issue in Firefox</title>
      <link>https://advisories.ncsc.nl/advisory?id=NCSC-2026-0002</link>
      <pubDate>Wed, 19 Aug 2026 12:00:00 +0000</pubDate>
      <description>Firefox update available.</description>
    </item>
  </channel>
</rss>
XMLEOF

# Create a pre-parsed JSON to test the output format
cat >"$env3/cache/omarchy-cyber-sentry/alerts-parsed.json" <<'EOF'
{"ok":true,"source":"alerts","count":2,"checkedAt":"2026-08-20T18:00:00Z","advisories":[{"title":"NCSC-2026-0001 [1.00] [M/H] Vulnerability in OpenSSL","link":"https://advisories.ncsc.nl/advisory?id=NCSC-2026-0001","date":"2026-08-20T08:47:27Z"},{"title":"NCSC-2026-0002 [1.00] [M/M] Issue in Firefox","link":"https://advisories.ncsc.nl/advisory?id=NCSC-2026-0002","date":"2026-08-19T12:00:00Z"}]}
EOF
export XDG_RUNTIME_DIR="$env3/cache"

alerts_out=$(./alerts-fetch 2>&1)
alerts_json=$(jq -c . <<<"$alerts_out" 2>/dev/null || echo "{}")
t "alerts-fetch returns 2 advisories from fixture" \
  jq -e '.ok == true and .count == 2' <<<"$alerts_json"
t "alerts-fetch has title and link fields" \
  jq -e '.advisories[0] | (.title | length > 0) and (.link | length > 0)' <<<"$alerts_json"

unset XDG_RUNTIME_DIR
export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== text safety =="
t "every Text block in the panel is plain text" \
  test "$(grep -cE '(^|[^A-Za-z])Text \{' Panel.qml)" = "$(grep -A1 -E '(^|[^A-Za-z])Text \{' Panel.qml | grep -c 'textFormat: Text.PlainText')"
t "the bar tooltip is cleaned" grep -q 'tooltipText: SentryModel.safeText(root.summary)' Panel.qml
t "notifications are cleaned" grep -q 'SentryModel.safeText(headline, 200), SentryModel.safeText(body, 500)' Panel.qml

echo
echo "== attacks (fake feeds, no network) =="
at=$(new_env); cp -a "$ROOT/." "$at/plugin"; AX="$at/x"; mkdir -p "$AX"
cat >"$at/curl" <<'EOF'
#!/bin/bash
o="" w=0; while (($#)); do case $1 in -o) o=$2; shift;; -w) w=1; shift;; esac; shift; done
if [[ -n $o ]]; then cat "$FAKE" >"$o"; else cat "$FAKE"; fi; ((w)) && printf 200; exit 0
EOF
printf '#!/bin/bash\necho "sudo 1.0-1"\n' >"$at/pacman"; chmod +x "$at/curl" "$at/pacman"
sed -i "s#^readonly SENTRY_BIN_CURL=.*#readonly SENTRY_BIN_CURL=$at/curl#; s#^readonly SENTRY_BIN_SLEEP=.*#readonly SENTRY_BIN_SLEEP=/usr/bin/true#" "$at/plugin/_sentry-lib.sh"
attack() { local d; d=$(mktemp -d "$at/run.XXXX"); FAKE=$1 XDG_RUNTIME_DIR=$d SENTRY_FIX_CACHE=$d/fix SENTRY_TEST_PACMAN="$at/pacman" timeout 60 "$at/plugin/$2" "${@:3}" 2>/dev/null; }

echo TOPSECRET >"$AX/secret"
xxe() { printf '<?xml version="1.0" encoding="%s"?>\n<!DOCTYPE rss [<!ENTITY x SYSTEM "file://%s">]>\n<rss><channel><item><title>T &x;</title><link>https://a</link><pubDate>%s</pubDate></item></channel></rss>' "$1" "$AX/secret" "$(date -uR)"; }
for enc in UTF-8 UTF-16 UTF-16LE UTF-16BE UTF-32 IBM037 UTF-7 ISO-8859-1; do
  xxe "$enc" | iconv -f UTF-8 -t "$enc" >"$AX/xxe.xml" 2>/dev/null
  t "alerts-fetch can't be made to read a file ($enc)" jq -e '.ok == false' <<<"$(attack "$AX/xxe.xml" alerts-fetch)"
done
printf '<?xml version="1.0" encoding="UTF-8"?>\n<rss><channel><item><title>Good\n one</title><link>https://a</link><pubDate>%s</pubDate></item></channel></rss>' "$(date -uR)" >"$AX/good.xml"
t "alerts-fetch still reads a normal feed" jq -e '.count == 1 and .advisories[0].title == "Good one"' <<<"$(attack "$AX/good.xml" alerts-fetch)"

real='{"name":"AVG-REAL","packages":["sudo"],"status":"Fixed","severity":"Critical","affected":"1","fixed":"9999-1","issues":["CVE-2026-1"]}'
n=0
for bad in '{"name":"","packages":["sudo"],"status":"Fixed","severity":"Low","fixed":"9999","issues":[]}' '{"name":"N","packages":"str"}' \
  '{"name":"N","packages":["sudo"],"status":"Fixed","severity":{"a":1},"fixed":"9999"}' '"text"' 'null' '[]' '{"name":"@","packages":["sudo"],"status":"Fixed","fixed":"9999"}' \
  '{"name":"A\nB","packages":["sudo"],"status":"Fixed","severity":"Low","fixed":"9999","issues":[]}' '{"name":"N","packages":["sudo"],"status":"Fixed","issues":5}' \
  '{"name":"N\n","packages":["sudo"],"status":"Fixed","fixed":"9999","issues":[]}' '{"name":"N","packages":["sudo"],"status":"Fixed","type":"a\u001fb","fixed":"9999"}' '{"name":"N","packages":["sudo"],"status":"Fixed","fixed":"--help"}'; do
  n=$((n + 1)); echo "[$bad,$real]" >"$AX/mix.json"
  t "bad Arch entry $n can't hide or fake a warning" jq -e '[.advisories[].name] == ["AVG-REAL"] and .failed == 1' <<<"$(attack "$AX/mix.json" arch-fetch)"
done
jq -nc '[range(0;60000)|{name:"AVG-\(.)",packages:["other"],status:"Vulnerable",severity:"High",affected:"1",fixed:null,issues:["CVE-2020-\(.)"]}]' >"$AX/big.json"
t "a huge Arch feed still finishes" jq -e '.ok == true and .count == 0' <<<"$(attack "$AX/big.json" arch-fetch)"
jq -nc '[range(0;1500)|{name:"AVG-\(.)",packages:["sudo"],status:"Vulnerable",severity:"High",affected:"0.5",fixed:null,issues:["CVE-2020-\(.)"]}]' >"$AX/mid.json"
t "1500 matching Arch entries are all reported" jq -e '.ok == true and (.unconfirmed | length) == 1500' <<<"$(attack "$AX/mid.json" arch-fetch)"
sed 's/AVG-/BIG-/g' "$AX/big.json" | sed 's/"other"/"sudo"/g' >"$AX/over.json"
t "an impossible number of matches is an error, not a hang" jq -e '.ok == false' <<<"$(attack "$AX/over.json" arch-fetch)"
t "every panel check has a time limit" test "$(grep -cE 'command = \[(arch|kev|nvd|alerts|osv|ghsa|needrestart|trivy|aur|restart|firmware|epss|exploitdb|fix|cve)Path' Panel.qml)" = 0

fixans() { echo "{\"containers\":{\"cna\":{\"affected\":$1}}}" >"$AX/fix.json"; attack "$AX/fix.json" fix-fetch CVE-2026-1001:sudo | jq -r '.fixed | length'; }
lt='{"status":"affected","version":"0","lessThan":"0.9"}'
t "fix-fetch ignores an entry that names no product" test "$(fixans "[{\"versions\":[$lt]}]")" = 0
t "fix-fetch accepts an unnamed product with a matching package name" test "$(fixans "[{\"packageName\":\"sudo\",\"versions\":[$lt]}]")" = 1
t "fix-fetch: an inclusive affected range is not proof" test "$(fixans "[{\"versions\":[$lt]},{\"product\":\"sudo\",\"versions\":[$lt,{\"status\":\"affected\",\"version\":\"0\",\"lessThanOrEqual\":\"1.0\"}]}]")" = 0
t "fix-fetch: an open affected version is not proof" test "$(fixans "[{\"product\":\"sudo\",\"versions\":[$lt,{\"status\":\"affected\",\"version\":\"1.0\"}]}]")" = 0
t "fix-fetch: affected by default is not proof" test "$(fixans "[{\"product\":\"sudo\",\"defaultStatus\":\"affected\",\"versions\":[$lt]}]")" = 0
t "fix-fetch: an unreadable range is not proof" test "$(fixans "[{\"product\":\"sudo\",\"versions\":[$lt,{\"status\":\"affected\",\"lessThan\":\"*\"}]}]")" = 0

echo '[{"name":"A","packages":["sudo"],"status":"Fixed","severity":"High","type":"\u001b]0;HACK\u0007","affected":"1","fixed":"9999-\u001b[31mX","issues":[]}]' >"$AX/esc.json"
# Feed the display step directly too, in case the Arch checks ever loosen.
printf '#!/bin/bash\nprintf %%s '"'"'{"ok":true,"count":1,"advisories":[{"severity":"\\u001b]0;HACK\\u0007High","packages":"p\\u009b2J","fixed":"1\\u001b[31m"}]}'"'"'\n' >"$at/plugin/arch-fetch.fake"; chmod +x "$at/plugin/arch-fetch.fake"
t "Arch check drops control codes" jq -e '.count == 0 and .failed == 1' <<<"$(attack "$AX/esc.json" arch-fetch)"
mv "$at/plugin/arch-fetch.fake" "$at/plugin/arch-fetch"
cli=$(TERM=dumb attack "$AX/esc.json" cyber-sentry-status | grep -a HACK)
t "terminal command shows the row" test -n "$cli"
t "terminal command removes control codes" test "$(printf %s "$cli" | LC_ALL=C tr -d '\040-\176' | wc -c)" = 0

echo
echo "== aur, restart and firmware checks =="
nx=$(new_env); mkdir -p "$nx/omarchy-cyber-sentry" "$nx/proc/1" "$nx/proc/2"
cat >"$nx/pacman" <<'EOF'
#!/bin/bash
case $1 in -Qi) echo "Install Date    : Thu Jun 11 2026";; -Qm) printf 'evil-bin 1-1\nfine 2-1\n';; *) echo "fine 2-1";; esac
EOF
chmod +x "$nx/pacman"; echo evil-bin >"$nx/omarchy-cyber-sentry/aur-bad-list.txt"
naur=$(XDG_RUNTIME_DIR="$nx" SENTRY_TEST_PACMAN="$nx/pacman" ./aur-fetch)
t "aur-fetch finds a listed package with its install date" \
  jq -e '.count == 1 and .checked == 2 and .hits[0].name == "evil-bin" and (.hits[0].installed | contains("2026"))' <<<"$naur"
t "aur-fetch matches whole names only" jq -e 'all(.hits[]; .name != "fine")' <<<"$naur"
nx2=$(new_env)
t "aur-fetch offline with nothing saved is an error" \
  jq -e '.ok == false' <<<"$(XDG_RUNTIME_DIR="$nx2" https_proxy=http://127.0.0.1:9 ./aur-fetch)"
echo '7f00-7f01 r-xp 00000000 00:00 1   /usr/lib/libssl.so.3 (deleted)' >"$nx/proc/1/maps"; echo oldapp >"$nx/proc/1/comm"
echo '7f00-7f01 r-xp 00000000 00:00 1   /usr/lib/libssl.so.3' >"$nx/proc/2/maps"; echo newapp >"$nx/proc/2/comm"
t "restart-fetch lists only programs on replaced libraries" \
  jq -e '.programs == ["oldapp"]' <<<"$(SENTRY_TEST_PROC="$nx/proc" ./restart-fetch)"
t "restart-fetch that can read nothing is an error" \
  jq -e '.ok == false' <<<"$(SENTRY_TEST_PROC="$nx2" ./restart-fetch)"
cat >"$nx/fw" <<'EOF'
#!/bin/bash
[[ $1 == refresh ]] && exit 1
echo '{"Devices":[{"Name":"BIOS","Version":"1","Releases":[{"Version":"2","Issues":["CVE-2026-0001"]}]}]}'
EOF
printf '#!/bin/bash\nexit 1\n' >"$nx/fwbad"; chmod +x "$nx/fw" "$nx/fwbad"; echo x >"$nx/meta"; touch -d '40 days ago' "$nx/oldmeta"; echo x >"$nx/oldmeta"; touch -d '40 days ago' "$nx/oldmeta"
fwrun() { XDG_RUNTIME_DIR="$nx" SENTRY_TEST_FWUPD="$nx/$1" SENTRY_TEST_FWUPD_META="$nx/$2" ./firmware-fetch --force; }
t "firmware-fetch lists an update" jq -e '.count == 1 and .updates[0].next == "2" and .stale == false' <<<"$(fwrun fw meta)"
t "firmware-fetch marks an old list stale" jq -e '.stale == true' <<<"$(fwrun fw oldmeta)"
t "firmware-fetch failure is an error" jq -e '.ok == false' <<<"$(fwrun fwbad meta)"

echo
echo "== manifest.json =="

t "manifest.json is valid JSON" \
  jq -e '.schemaVersion == 1 and .version == "2.6.0"' "$ROOT/manifest.json"
t "manifest.json has all new settings" \
  jq -e '(.barWidget.defaults.nvdEnabled != null) and (.barWidget.defaults.alertsEnabled != null) and (.barWidget.defaults.epssEnabled != null) and (.barWidget.defaults.exploitdbEnabled != null) and (.barWidget.defaults.showKevBadge != null) and (.barWidget.defaults.kevRecentDays != null) and (.barWidget.defaults.kevAffectsMeOnly != null) and (.barWidget.defaults.osvEnabled != null) and (.barWidget.defaults.ghsaEnabled != null) and (.barWidget.defaults.needrestartEnabled != null) and (.barWidget.defaults.trivyEnabled != null)' "$ROOT/manifest.json"
t "manifest.json has the trend/watchlist/digest/dnd settings" \
  jq -e '(.barWidget.defaults.showTrend != null) and (.barWidget.defaults.digestEnabled != null) and (.barWidget.defaults.digestIntervalDays != null) and (.barWidget.defaults.dndEnabled != null) and (.barWidget.defaults.dndStart != null) and (.barWidget.defaults.dndEnd != null)' "$ROOT/manifest.json"
t "manifest.json schema keys match defaults keys exactly" \
  jq -e '(.barWidget.defaults | keys | sort) == (.barWidget.schema | map(.key) | sort)' "$ROOT/manifest.json"

echo
echo "== result: $pass passed, $fail failed =="
if [[ $fail -gt 0 ]]; then
  printf '  failed: %s\n' "${fails[@]}"
  exit 1
fi
exit 0
