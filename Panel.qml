import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "SentryModel.js" as SentryModel

// cyber.sentry — a cybersecurity threat-intel bar widget + panel.
//
// Sources: Arch Security Tracker, CISA KEV, NVD 2.0, ExploitDB,
// NCSC-NL advisories. EPSS scores enrich all CVE-bearing rows.
//
// v2.0: added NVD Recent, Alerts, EPSS, ExploitDB, KEV-installed
// correlation, bootstrap notification suppression, recency filters.
// v2.2: added an exposure-trend sparkline, a CVE watchlist, a weekly
// digest notification, theme-derived severity colors, a do-not-disturb
// notification schedule, and the cyber-sentry-status CLI companion.

Panel {
  id: root

  readonly property string pluginId: "cyber.sentry"

  moduleName: pluginId
  ipcTarget: pluginId

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  readonly property string shieldGlyph: "󰕥"   // nf-md-shield-check
  readonly property string refreshGlyph: "󰑐"  // nf-md-refresh
  readonly property string pauseGlyph: "󰏤"    // nf-md-pause
  readonly property string closeGlyph: "󰅖"    // nf-md-close
  readonly property string alertGlyph: "󰀦"    // nf-md-alert-circle

  readonly property string archPath: Qt.resolvedUrl("arch-fetch").toString().replace(/^file:\/\//, "")
  readonly property string kevPath: Qt.resolvedUrl("kev-fetch").toString().replace(/^file:\/\//, "")
  readonly property string cvePath: Qt.resolvedUrl("cve-fetch").toString().replace(/^file:\/\//, "")
  readonly property string epssPath: Qt.resolvedUrl("epss-fetch").toString().replace(/^file:\/\//, "")
  readonly property string exploitdbPath: Qt.resolvedUrl("exploitdb-fetch").toString().replace(/^file:\/\//, "")
  readonly property string nvdPath: Qt.resolvedUrl("nvd-fetch").toString().replace(/^file:\/\//, "")
  readonly property string alertsPath: Qt.resolvedUrl("alerts-fetch").toString().replace(/^file:\/\//, "")
  readonly property string osvPath: Qt.resolvedUrl("osv-fetch").toString().replace(/^file:\/\//, "")
  readonly property string ghsaPath: Qt.resolvedUrl("ghsa-fetch").toString().replace(/^file:\/\//, "")
  readonly property string needrestartPath: Qt.resolvedUrl("needrestart-fetch").toString().replace(/^file:\/\//, "")
  readonly property string fixPath: Qt.resolvedUrl("fix-fetch").toString().replace(/^file:\/\//, "")
  readonly property string trivyPath: Qt.resolvedUrl("trivy-fetch").toString().replace(/^file:\/\//, "")

  readonly property string aurPath: Qt.resolvedUrl("aur-fetch").toString().replace(/^file:\/\//, "")
  readonly property string restartPath: Qt.resolvedUrl("restart-fetch").toString().replace(/^file:\/\//, "")
  readonly property string firmwarePath: Qt.resolvedUrl("firmware-fetch").toString().replace(/^file:\/\//, "")
  readonly property string posturePath: Qt.resolvedUrl("posture-fetch").toString().replace(/^file:\/\//, "")
  readonly property string binauditPath: Qt.resolvedUrl("binaudit-fetch").toString().replace(/^file:\/\//, "")
  readonly property string exposePath: Qt.resolvedUrl("expose-fetch").toString().replace(/^file:\/\//, "")
  readonly property string sbomPath: Qt.resolvedUrl("sbom-export").toString().replace(/^file:\/\//, "")
  readonly property string exploitedPath: Qt.resolvedUrl("exploited-fetch").toString().replace(/^file:\/\//, "")
  readonly property string integrityPath: Qt.resolvedUrl("integrity-fetch").toString().replace(/^file:\/\//, "")
  readonly property string pkgbuildPath: Qt.resolvedUrl("pkgbuild-fetch").toString().replace(/^file:\/\//, "")
  readonly property string extPath: Qt.resolvedUrl("ext-fetch").toString().replace(/^file:\/\//, "")
  readonly property string eolPath: Qt.resolvedUrl("eol-fetch").toString().replace(/^file:\/\//, "")
  readonly property string weaponPath: Qt.resolvedUrl("weapon-fetch").toString().replace(/^file:\/\//, "")

  readonly property string stateDir: Quickshell.env("HOME") + "/.local/state/omarchy/settings"
  readonly property string configPath: stateDir + "/cyber-sentry.json"
  readonly property string notifyStatePath: stateDir + "/cyber-sentry-state.json"
  readonly property string historyPath: stateDir + "/cyber-sentry-history.json"
  readonly property int historyMaxPoints: 200
  readonly property int historyMinIntervalMs: 5 * 60000

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color accentColor: Commons.Color.accent
  readonly property color mutedColor: Commons.Color.muted
  readonly property color dim: Qt.darker(foreground, 1.45)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  // Left/right bars are a narrow column (bar.barSize wide): BarIconButton sizes
  // itself for them, and the badge below is kept inside the column.
  readonly property bool vertical: bar ? bar.vertical === true : false

  // --- pop-out window --------------------------------------------------------
  // The panel's content can move out of the bar popup into a normal window
  // the compositor tiles and resizes. Content is moved, not copied, so the
  // two never disagree. Each tab's list is listHeight tall: fixed in the
  // popup, and in the window whatever height the window leaves for it.
  readonly property string popoutGlyph: "󰏌"   // nf-md-open_in_new
  readonly property string dockGlyph: "󱔓"     // nf-md-dock_top
  property bool poppedOut: false
  property Item dockedParent: null
  readonly property real dockedListHeight: Style.space(340)
  readonly property real minListHeight: Style.space(160)
  property real listHeight: dockedListHeight

  // --- schema-driven settings ------------------------------------------------
  readonly property int refreshIntervalMs: Math.round(SentryModel.clamp(setting("refreshIntervalMin", 30), 10, 1440, 30)) * 60000
  readonly property string severityThreshold: String(setting("severityThreshold", "Medium"))
  readonly property bool archEnabled: setting("archEnabled", true)
  readonly property bool kevEnabled: setting("kevEnabled", true)
  readonly property bool nvdEnabled: setting("nvdEnabled", true)
  readonly property bool alertsEnabled: setting("alertsEnabled", true)
  readonly property bool epssEnabled: setting("epssEnabled", true)
  readonly property bool exploitdbEnabled: setting("exploitdbEnabled", true)
  readonly property bool osvEnabled: setting("osvEnabled", true)
  readonly property bool ghsaEnabled: setting("ghsaEnabled", true)
  readonly property bool needrestartEnabled: setting("needrestartEnabled", true)
  readonly property bool trivyEnabled: setting("trivyEnabled", true)
  readonly property bool aurCheckEnabled: setting("aurCheckEnabled", true)
  readonly property bool restartCheckEnabled: setting("restartCheckEnabled", true)
  readonly property bool firmwareCheckEnabled: setting("firmwareCheckEnabled", true)
  readonly property bool postureCheckEnabled: setting("postureCheckEnabled", true)
  readonly property bool weaponEnabled: setting("weaponEnabled", true)
  readonly property bool eolCheckEnabled: setting("eolCheckEnabled", true)
  readonly property bool extCheckEnabled: setting("extCheckEnabled", true)
  readonly property bool pkgbuildCheckEnabled: setting("pkgbuildCheckEnabled", true)
  readonly property bool integrityCheckEnabled: setting("integrityCheckEnabled", true)
  readonly property bool binauditEnabled: setting("binauditEnabled", true)
  readonly property bool binauditSkipPrivate: setting("binauditSkipPrivate", true)
  readonly property bool binauditGovulncheck: setting("binauditGovulncheck", true)
  readonly property bool osvSendUnconfirmed: setting("osvSendUnconfirmed", false)
  readonly property string binauditPrivatePatterns: String(setting("binauditPrivatePatterns", "") || "").trim()
  readonly property bool exposeCheckEnabled: setting("exposeCheckEnabled", true)
  readonly property bool euvdEnabled: setting("euvdEnabled", true)
  readonly property string vulncheckToken: String(setting("vulncheckToken", "") || "").trim()
  readonly property bool exploitedEnabled: euvdEnabled || vulncheckToken !== ""
  readonly property bool notifyOnAffected: setting("notifyOnAffected", true)
  readonly property bool notifyOnKev: setting("notifyOnKev", true)
  readonly property bool notifyOnNvd: setting("notifyOnNvd", false)
  readonly property bool notifyOnAlerts: setting("notifyOnAlerts", false)
  readonly property bool notifyOnPrograms: setting("notifyOnPrograms", true)
  readonly property int notifyCooldownMs: Math.round(SentryModel.clamp(setting("notifyCooldownMin", 60), 5, 1440, 60)) * 60000
  readonly property int maxItems: Math.round(SentryModel.clamp(setting("maxItems", 50), 10, 500, 10))
  readonly property bool showBadge: setting("showBadge", true)
  readonly property bool showKevBadge: setting("showKevBadge", false)
  readonly property int kevRecentDays: Math.round(SentryModel.clamp(setting("kevRecentDays", 90), 0, 365, 90))
  readonly property bool kevAffectsMeOnly: setting("kevAffectsMeOnly", false)
  readonly property bool showTrend: setting("showTrend", true)
  readonly property bool digestEnabled: setting("digestEnabled", true)
  readonly property int digestIntervalDays: Math.round(SentryModel.clamp(setting("digestIntervalDays", 7), 1, 30, 7))
  readonly property bool dndEnabled: setting("dndEnabled", false)
  readonly property string dndStart: String(setting("dndStart", "22:00"))
  readonly property string dndEnd: String(setting("dndEnd", "07:00"))

  // --- live state -----------------------------------------------------------
  property var archParsed: null
  property var kevParsed: null
  property var nvdParsed: null
  property var alertsParsed: null
  property var epssParsed: null
  property var exploitdbParsed: null
  property var osvParsed: null
  property var ghsaParsed: null
  property var needrestartParsed: null
  property var trivyParsed: null
  property var aurParsed: null
  property bool aurFetching: false
  property var restartParsed: null
  property bool restartFetching: false
  property var firmwareParsed: null
  property bool firmwareFetching: false
  property var postureParsed: null
  property bool postureFetching: false
  property var weaponParsed: null
  property var eolParsed: null
  property var extParsed: null
  property var pkgbuildParsed: null
  property var integrityParsed: null
  property var binParsed: null
  property bool binFetching: false
  property var exposeParsed: null
  property bool exposeFetching: false
  property var exploitedParsed: null
  property string sbomStatus: ""
  property bool exploitedFetching: false
  property bool integrityFetching: false
  property bool pkgbuildFetching: false
  property bool extFetching: false
  property bool eolFetching: false
  property bool weaponFetching: false
  property string cveDetailEvidence: ""
  property var fixParsed: null
  property bool fixRerun: false
  property var installedMap: ({})
  property var aurPackages: []
  property var flatpakPackages: []
  readonly property var foreignPackages: SentryModel.foreignPackages(aurPackages, flatpakPackages)
  // Never fold into totalBadge/urgent color below: these are real installed
  // packages, not detected threats — only uncorrelated by Arch Security Tracker.
  readonly property int foreignCount: foreignPackages.length
  property bool initialized: false
  property bool archFetching: false
  property bool kevFetching: false
  property bool nvdFetching: false
  property bool alertsFetching: false
  property bool epssFetching: false
  property bool exploitdbFetching: false
  property bool epssStarted: false
  property bool exploitdbStarted: false
  property bool osvFetching: false
  property bool ghsaFetching: false
  property bool needrestartFetching: false
  property bool trivyFetching: false
  property var notified: ({})
  // Per-source time of the last successful notification pass (in-memory
  // only); see SentryModel.newNotifiable for how it gates re-notification.
  property var notifySeenAt: ({})
  property real lastDigestAt: 0
  property bool stateLoaded: false
  property var history: []
  property bool historyLoaded: false
  property bool bootstrapDone: false
  property int activeTab: 0  // 0=System, 1=Exploited, 2=Recent, 3=Alerts, 4=Foreign, 5=Dev, 6=Containers, 7=Host
  property string cveDetailTitle: ""
  property string cveDetailText: ""
  property bool cveDetailOpen: false
  property bool cveDetailError: false
  property var cveDetailFix: null
  // A command for the open Host-tab detail ("" for every other detail).
  property string hostDetailCommand: ""

  property var userConfig: ({})
  property bool configLoaded: false

  readonly property bool refreshing: archFetching || kevFetching || nvdFetching || alertsFetching || epssFetching || exploitdbFetching || weaponFetching || exploitedFetching || osvFetching || binFetching || ghsaFetching || needrestartFetching || trivyFetching
  readonly property bool paused: conf("paused", false)

  // --- config / settings lookups -------------------------------------------
  function booleanValue(value) {
    if (typeof value === "string") return value !== "false" && value !== "0" && value !== ""
    return value !== false
  }

  function setting(key, fallback) {
    var value = settings ? settings[key] : undefined
    if (value === undefined || value === null) return fallback
    if (typeof fallback !== "boolean") return value
    return booleanValue(value)
  }

  function conf(key, fallback) {
    var value
    if (userConfig && userConfig[key] !== undefined && userConfig[key] !== null) value = userConfig[key]
    var fromShell = settings ? settings[key] : undefined
    if (value === undefined && fromShell !== undefined && fromShell !== null) value = fromShell
    if (value === undefined) return fallback
    return typeof fallback === "boolean" ? booleanValue(value) : value
  }

  function applyUserConfig(raw) {
    var parsed
    try {
      parsed = JSON.parse(String(raw || "{}"))
    } catch (e) {
      parsed = {}
    }
    userConfig = (parsed && typeof parsed === "object") ? parsed : ({})
    configLoaded = true
  }

  function saveConfig(values) {
    var next = ({})
    for (var k in userConfig) next[k] = userConfig[k]
    for (var key in values) {
      if (values[key] === null) delete next[key]
      else next[key] = values[key]
    }
    userConfig = next
    configFile.setText(JSON.stringify(next, null, 2) + "\n")
  }

  // --- derived data ----------------------------------------------------------
  // enrichedRows is deliberately NOT a live binding on archParsed/kevParsed/etc.
  // It used to be, which meant it fully recomputed (buildRows + 3 merges,
  // including the installMerge KEV/installed correlation) on every single one
  // of the ~9 fetch sources' independent async completion — up to ~9x in the
  // burst that unpausing (or startup, which fires the same burst) triggers.
  // That repeated recompute, not any one source's cost alone, was the
  // remaining CPU spike/lag on toggle. Instead it's recomputed once via
  // recomputeEnrichedRows(), debounced through enrichedRowsDebounce so a
  // burst of near-simultaneous completions collapses into one recompute.
  property var enrichedRows: []

  function recomputeEnrichedRows() {
    var r = SentryModel.buildRows(archParsed, kevParsed, nvdParsed, alertsParsed, osvParsed, ghsaParsed, trivyParsed,
      binauditEnabled ? binParsed : null)
    if (epssParsed) r = SentryModel.epssMerge(r, epssParsed)
    if (exploitdbParsed) r = SentryModel.exploitMerge(r, exploitdbParsed)
    // Always run: besides Metasploit/nuclei it marks rows whose CVE is in KEV.
    r = SentryModel.weaponMerge(r, weaponEnabled ? weaponParsed : null, kevParsed, exploitedEnabled ? exploitedParsed : null)
    if (Object.keys(installedMap).length > 0) r = SentryModel.installMerge(r, installedMap)
    var wanted = r
    if (kevRecentDays > 0) wanted = r.filter(function(x) { return x.type !== "kev" })
      .concat(SentryModel.kevRecentFilter(SentryModel.kevRows(r), kevRecentDays))
    checkFixes(SentryModel.fixArgs(wanted))
    if (fixParsed) r = SentryModel.fixMerge(r, fixParsed)
    enrichedRows = r
  }

  // Runs when the list of questions, or the installed versions, changed.
  property string fixAsked: ""
  function checkFixes(args) {
    var key = args.join(" ") + "#" + JSON.stringify(installedMap) + "#" + fixRound
    if (key === fixAsked || args.length === 0) return
    if (fixProcess.running) { fixRerun = true; return }
    fixAsked = key
    fixProcess.command = ["/usr/bin/timeout", "-k", "5", "900", fixPath].concat(args)
    fixProcess.running = true
  }
  // Raised on each refresh so lookups that didn't finish are retried.
  property int fixRound: 0

  function applyFix(exitCode, out) {
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    // After a failed check nothing is hidden on old evidence.
    fixParsed = parsed && parsed.ok === true ? parsed : null
    fixRerun = false
    enrichedRowsDebounce.restart()
  }

  readonly property var watchlist: {
    var w = conf("watchlist", [])
    return Array.isArray(w) ? w : []
  }

  function toggleWatch(cveId) {
    if (!cveId) return
    var next = watchlist.slice()
    var idx = next.indexOf(cveId)
    if (idx >= 0) next.splice(idx, 1)
    else next.push(cveId)
    saveConfig({ watchlist: next })
  }

  readonly property var dismissed: {
    var d = conf("dismissed", [])
    return Array.isArray(d) ? d : []
  }

  function toggleDismiss(cveId) {
    if (!cveId) return
    var next = dismissed.slice()
    var idx = next.indexOf(cveId)
    if (idx >= 0) next.splice(idx, 1)
    else next.push(cveId)
    saveConfig({ dismissed: next })
  }

  function clearDismissed() {
    saveConfig({ dismissed: [] })
  }

  property string searchQuery: ""

  readonly property var unconfirmedRows: SentryModel.sortBySeverity(
    SentryModel.filterOutDismissed(
      SentryModel.filterByThresholdOrWatched(SentryModel.unconfirmedRows(enrichedRows), severityThreshold, watchlist),
      dismissed))
  // Confirmed advisories first, then the unconfirmed ones.
  readonly property var systemRows: SentryModel.filterBySearch(SentryModel.sortBySeverity(
    SentryModel.filterOutDismissed(
      SentryModel.filterByThresholdOrWatched(SentryModel.archRows(enrichedRows), severityThreshold, watchlist),
      dismissed)
  ).concat(unconfirmedRows), searchQuery).slice(0, maxItems)
  readonly property var fixSummary: SentryModel.fixableSummary(systemRows)
  readonly property var kevFiltered: {
    var kRows = SentryModel.kevRows(enrichedRows)
    if (kevRecentDays > 0) kRows = SentryModel.kevRecentFilter(kRows, kevRecentDays)
    if (kevAffectsMeOnly) kRows = kRows.filter(function(r) { return r.installed })
    kRows = SentryModel.filterOutDismissed(kRows, dismissed)
    kRows = SentryModel.filterBySearch(kRows, searchQuery)
    return SentryModel.sortByDateDesc(kRows).slice(0, maxItems)
  }
  readonly property var nvdRows: SentryModel.filterBySearch(SentryModel.sortBySeverity(
    SentryModel.filterOutDismissed(
      SentryModel.filterByThresholdOrWatched(
        SentryModel.mergeNvdAndGhsa(SentryModel.nvdRows(enrichedRows), SentryModel.ghsaRows(enrichedRows)),
        severityThreshold, watchlist),
      dismissed)
  ), searchQuery).slice(0, maxItems)
  readonly property var alertRows: SentryModel.filterBySearch(
    SentryModel.sortByDateDesc(SentryModel.alertRows(enrichedRows)), searchQuery
  ).slice(0, maxItems)
  readonly property var osvRows: SentryModel.filterBySearch(SentryModel.sortBySeverity(
    SentryModel.filterOutDismissed(
      SentryModel.filterByThresholdOrWatched(SentryModel.osvRows(enrichedRows), severityThreshold, watchlist),
      dismissed)
  ), searchQuery).slice(0, maxItems)
  readonly property var trivyRows: SentryModel.filterBySearch(SentryModel.sortBySeverity(
    SentryModel.filterOutDismissed(
      SentryModel.filterByThresholdOrWatched(SentryModel.trivyRows(enrichedRows), severityThreshold, watchlist),
      dismissed)
  ), searchQuery).slice(0, maxItems)
  readonly property var foreignFiltered: SentryModel.filterBySearch(foreignPackages, searchQuery)
  readonly property int dismissedCount: dismissed.length

  readonly property int badgeCount: SentryModel.affectedCount(archParsed, severityThreshold)
  readonly property int kevCount: kevFiltered.length
  // Intentionally excludes foreignCount — see its declaration above.
  readonly property int totalBadge: (showKevBadge ? badgeCount + kevCount : badgeCount) + badPackages.length + maliciousPackages.length + postureBad + extBad
  readonly property bool badgeVisible: showBadge && totalBadge > 0 && !paused

  // Theme-derived severity colors, following the same idiom Omarchy's own
  // notification cards use for collapsing more urgency levels than the
  // theme has distinct tokens for: the alarm color (urgent) at full and
  // reduced alpha for the two most severe tiers, then accent/muted for the
  // remaining two. Omarchy has no danger/warning/success scale — only
  // foreground/background/accent/urgent/muted — so this is a deliberate
  // choice, not a stand-in for a "real" 4-hue palette that doesn't exist.
  function severityColor(sev) {
    switch (SentryModel.severityKey(sev)) {
      case "critical": return urgent
      case "high": return Qt.rgba(urgent.r, urgent.g, urgent.b, 0.7)
      case "medium": return accentColor
      case "low": return mutedColor
      default: return dim
    }
  }

  function riskColor(tier) {
    switch (tier) {
      case "CRITICAL": return urgent
      case "HIGH": return Qt.rgba(urgent.r, urgent.g, urgent.b, 0.75)
      default: return dim
    }
  }

  readonly property string archStatusLabel: {
    if (!archEnabled) return "off"
    if (archFetching) return "syncing"
    if (archParsed === null) return "idle"
    return SentryModel.sourceState(archParsed)
  }

  readonly property string kevStatusLabel: {
    if (!kevEnabled) return "off"
    if (kevFetching) return "syncing"
    if (kevParsed === null) return "idle"
    return SentryModel.sourceState(kevParsed)
  }

  readonly property string nvdStatusLabel: {
    if (!nvdEnabled) return "off"
    if (nvdFetching) return "syncing"
    if (nvdParsed === null) return "idle"
    return SentryModel.sourceState(nvdParsed)
  }

  readonly property string alertsStatusLabel: {
    if (!alertsEnabled) return "off"
    if (alertsFetching) return "syncing"
    if (alertsParsed === null) return "idle"
    return SentryModel.sourceState(alertsParsed)
  }

  readonly property string epssStatusLabel: {
    if (!epssEnabled) return "off"
    if (epssFetching) return "syncing"
    if (epssParsed === null) return "idle"
    return SentryModel.sourceState(epssParsed)
  }

  readonly property string exploitdbStatusLabel: {
    if (!exploitdbEnabled) return "off"
    if (exploitdbFetching) return "syncing"
    if (exploitdbParsed === null) return "idle"
    return SentryModel.sourceState(exploitdbParsed)
  }

  readonly property string osvStatusLabel: {
    if (!osvEnabled) return "off"
    if (osvFetching) return "syncing"
    if (osvParsed === null) return "idle"
    return SentryModel.sourceState(osvParsed)
  }

  readonly property string ghsaStatusLabel: {
    if (!ghsaEnabled) return "off"
    if (ghsaFetching) return "syncing"
    if (ghsaParsed === null) return "idle"
    return SentryModel.sourceState(ghsaParsed)
  }

  readonly property string needrestartStatusLabel: {
    if (!needrestartEnabled) return "off"
    if (needrestartFetching) return "syncing"
    if (needrestartParsed === null) return "idle"
    if (!SentryModel.sourceOk(needrestartParsed)) return "error"
    return !needrestartParsed.available ? "unknown" : needrestartParsed.kernelStatus === "outdated" ? "reboot" : "ok"
  }

  readonly property string trivyStatusLabel: {
    if (!trivyEnabled) return "off"
    if (trivyFetching) return "syncing"
    if (trivyParsed === null) return "idle"
    if (!SentryModel.sourceOk(trivyParsed)) return "error"
    return trivyParsed.available ? SentryModel.sourceState(trivyParsed) : "not installed"
  }

  readonly property bool kernelNeedsReboot: needrestartEnabled
    && needrestartParsed !== null
    && SentryModel.sourceOk(needrestartParsed)
    && needrestartParsed.kernelStatus === "outdated"

  readonly property string lastUpdatedText: {
    var sources = [archParsed, kevParsed, nvdParsed, alertsParsed, epssParsed, exploitdbParsed, weaponParsed, osvParsed, ghsaParsed, needrestartParsed, trivyParsed]
    var newest = ""
    for (var i = 0; i < sources.length; i++) {
      var t = SentryModel.checkedAt(sources[i])
      if (t > newest) newest = t
    }
    return SentryModel.timeAgo(newest, Date.now())
  }

  // Enabled sources whose last check failed, so an empty result is never
  // described as "up to date".
  readonly property var failedSources: {
    // Read from the last result, not the label, so it doesn't flicker while
    // a new check is running.
    var all = [["Arch", archEnabled, archParsed], ["KEV", kevEnabled, kevParsed], ["NVD", nvdEnabled, nvdParsed],
      ["alerts", alertsEnabled, alertsParsed], ["OSV", osvEnabled, osvParsed], ["GHSA", ghsaEnabled, ghsaParsed],
      ["AUR list", aurCheckEnabled, aurParsed], ["restart", restartCheckEnabled, restartParsed],
      ["firmware", firmwareCheckEnabled, firmwareParsed], ["host", postureCheckEnabled, postureParsed],
      ["Metasploit/nuclei", weaponEnabled, weaponParsed], ["end-of-life", eolCheckEnabled, eolParsed],
      ["extensions", extCheckEnabled, extParsed], ["AUR scripts", pkgbuildCheckEnabled, pkgbuildParsed],
      ["integrity", integrityCheckEnabled, integrityParsed], ["programs", binauditEnabled, binParsed],
      ["services", exposeCheckEnabled, exposeParsed], ["EUVD/VulnCheck", exploitedEnabled, exploitedParsed]]
    return all.filter(function(s) { return s[1] && s[2] !== null && (!SentryModel.sourceOk(s[2]) || s[2].failed > 0) })
      .map(function(s) { return s[0] })
  }
  readonly property bool unknownState: initialized && !paused && failedSources.length > 0

  readonly property var badPackages: aurCheckEnabled && SentryModel.sourceOk(aurParsed) ? aurParsed.hits : []
  // Dev packages OSV lists as malware (MAL- ids / CWE-506), not just buggy.
  readonly property var maliciousPackages: osvEnabled && SentryModel.sourceOk(osvParsed) ? SentryModel.maliciousPackages(osvParsed) : []
  readonly property var stalePrograms: restartCheckEnabled && SentryModel.sourceOk(restartParsed) ? restartParsed.programs : []
  readonly property var firmwareUpdates: firmwareCheckEnabled && SentryModel.sourceOk(firmwareParsed) ? firmwareParsed.updates : []
  // Host posture checks (posture-fetch). Warnings show in the Host tab and
  // summary; only "bad" results (malware leftovers, unsigned repos) reach the
  // bar badge, so a long-standing choice like Secure Boot off can't keep it lit.
  readonly property var postureChecks: postureCheckEnabled && SentryModel.sourceOk(postureParsed) ? postureParsed.checks : []
  readonly property var eolRows: eolCheckEnabled && SentryModel.sourceOk(eolParsed) ? SentryModel.eolChecks(eolParsed) : []
  readonly property int eolCount: eolRows.filter(function(r) { return r.status === "warn" }).length
  readonly property var extRows: extCheckEnabled && SentryModel.sourceOk(extParsed) ? SentryModel.extChecks(extParsed) : []
  readonly property int extIssues: extRows.filter(function(r) { return r.status === "warn" || r.status === "bad" }).length
  readonly property int extBad: extRows.filter(function(r) { return r.status === "bad" }).length
  readonly property var pkgbuildRows: pkgbuildCheckEnabled && SentryModel.sourceOk(pkgbuildParsed) ? SentryModel.pkgbuildChecks(pkgbuildParsed) : []
  readonly property int pkgbuildIssues: pkgbuildRows.filter(function(r) { return r.status === "warn" }).length
  readonly property var integrityRows: integrityCheckEnabled && SentryModel.sourceOk(integrityParsed) ? SentryModel.integrityChecks(integrityParsed) : []
  readonly property int integrityIssues: integrityRows.filter(function(r) { return r.status === "warn" }).length
  readonly property var exposeRows: exposeCheckEnabled && SentryModel.sourceOk(exposeParsed) ? SentryModel.exposeChecks(exposeParsed) : []
  readonly property int exposeIssues: exposeRows.filter(function(r) { return r.status === "warn" }).length
  readonly property var hostRows: postureChecks.concat(exposeRows).concat(integrityRows).concat(extRows).concat(pkgbuildRows).concat(eolRows)
  readonly property int hostIssues: postureIssues + eolCount + extIssues + pkgbuildIssues + integrityIssues + exposeIssues
  readonly property int postureIssues: postureCheckEnabled && SentryModel.sourceOk(postureParsed) ? (postureParsed.count || 0) : 0
  readonly property int postureBad: postureCheckEnabled && SentryModel.sourceOk(postureParsed) ? (postureParsed.bad || 0) : 0

  function checkLabel(enabled, fetching, parsed) {
    if (!enabled) return "off"
    if (fetching) return "syncing"
    if (parsed === null) return "idle"
    if (parsed.ok === true && parsed.available === false) return "not installed"
    var state = SentryModel.sourceState(parsed)
    return state !== "error" && parsed.count > 0 ? String(parsed.count) : state
  }

  readonly property string summary: {
    if (paused) return "Sentry paused"
    if (!initialized) return "Checking for threats…"
    var parts = []
    if (maliciousPackages.length > 0) parts.push(maliciousPackages.length + " malicious package")
    if (badPackages.length > 0) parts.push(badPackages.length + " package on Arch's tampered list")
    if (stalePrograms.length > 0) parts.push(stalePrograms.length + " to restart")
    if (firmwareUpdates.length > 0) parts.push(firmwareUpdates.length + " firmware")
    if (postureIssues > 0) parts.push(postureIssues + " host " + (postureIssues === 1 ? "issue" : "issues"))
    if (eolCount > 0) parts.push(eolCount + " end-of-life")
    if (extIssues > 0) parts.push(extIssues + " extension " + (extIssues === 1 ? "issue" : "issues"))
    if (pkgbuildIssues > 0) parts.push(pkgbuildIssues + " AUR script " + (pkgbuildIssues === 1 ? "warning" : "warnings"))
    if (integrityIssues > 0) parts.push("package files changed")
    if (failedSources.length > 0) parts.push("not checked: " + failedSources.join(", "))
    if (badgeCount > 0) parts.push(badgeCount + " affected")
    if (unconfirmedRows.length > 0) parts.push(unconfirmedRows.length + " unconfirmed")
    if (kevCount > 0) parts.push(kevCount + " exploited")
    if (nvdRows.length > 0) parts.push(nvdRows.length + " recent CVE")
    if (alertRows.length > 0) parts.push(alertRows.length + " alert")
    if (osvRows.length > 0) parts.push(osvRows.length + " dev package/program")
    if (trivyRows.length > 0) parts.push(trivyRows.length + " container")
    if (parts.length > 0) return parts.join(" · ")
    return "No threats matching the threshold — you are up to date"
  }

  // --- fetching -------------------------------------------------------------
  function refreshInstalled() {
    // Absolute path, not ambient-PATH "pacman" — this drives the same
    // installed-package correlation the fetch scripts' security checks
    // depend on; a shadowed pacman would silently poison it.
    if (!installedProcess.running) {
      installedProcess.command = ["/usr/bin/pacman", "-Q"]
      installedProcess.running = true
    }
    if (!aurProcess.running) {
      aurProcess.command = ["/usr/bin/pacman", "-Qm"]
      aurProcess.running = true
    }
    // Flatpak is optional and often absent — wrapped in a shell existence
    // check on the fixed absolute path (never ambient-PATH "flatpak") so
    // this always exits cleanly when it's not installed.
    if (!flatpakProcess.running) {
      flatpakProcess.command = ["/bin/sh", "-c",
        "test -x /usr/bin/flatpak && /usr/bin/flatpak list --app --columns=application,version || true"]
      flatpakProcess.running = true
    }
  }

  function refresh() {
    if (paused) return
    if (!fixProcess.running) fixRound++
    refreshInstalled()
    if (archEnabled && !archFetching) {
      archFetching = true
      archProcess.command = ["/usr/bin/timeout", "-k", "5", "120", archPath]
      archProcess.running = true
    }
    if (kevEnabled && !kevFetching) {
      kevFetching = true
      kevProcess.command = ["/usr/bin/timeout", "-k", "5", "120", kevPath]
      kevProcess.running = true
    }
    if (nvdEnabled && !nvdFetching) {
      nvdFetching = true
      nvdProcess.command = ["/usr/bin/timeout", "-k", "5", "180", nvdPath]
      nvdProcess.running = true
    }
    if (alertsEnabled && !alertsFetching) {
      alertsFetching = true
      alertsProcess.command = ["/usr/bin/timeout", "-k", "5", "90", alertsPath]
      alertsProcess.running = true
    }
    if (osvEnabled && !osvFetching) {
      osvFetching = true
      osvProcess.command = ["/usr/bin/timeout", "-k", "5", "900", osvPath]
      osvProcess.running = true
    }
    if (ghsaEnabled && !ghsaFetching) {
      ghsaFetching = true
      ghsaProcess.command = ["/usr/bin/timeout", "-k", "5", "120", ghsaPath]
      ghsaProcess.running = true
    }
    if (needrestartEnabled && !needrestartFetching) {
      needrestartFetching = true
      needrestartProcess.command = ["/usr/bin/timeout", "-k", "5", "60", needrestartPath]
      needrestartProcess.running = true
    }
    if (trivyEnabled && !trivyFetching) {
      trivyFetching = true
      trivyProcess.command = ["/usr/bin/timeout", "-k", "5", "480", trivyPath]
      trivyProcess.running = true
    }
    if (aurCheckEnabled && !aurFetching) {
      aurFetching = true
      aurListProcess.command = ["/usr/bin/timeout", "-k", "5", "90", aurPath]
      aurListProcess.running = true
    }
    if (restartCheckEnabled && !restartFetching) {
      restartFetching = true
      restartProcess.command = ["/usr/bin/timeout", "-k", "5", "60", restartPath]
      restartProcess.running = true
    }
    if (exploitedEnabled && !exploitedFetching) {
      exploitedFetching = true
      exploitedProcess.command = ["/usr/bin/timeout", "-k", "5", "600", exploitedPath]
      exploitedProcess.running = true
    }
    if (binauditEnabled && !binFetching) {
      binFetching = true
      binProcess.command = ["/usr/bin/timeout", "-k", "5", "300", binauditPath]
      binProcess.running = true
    }
    if (exposeCheckEnabled && !exposeFetching) {
      exposeFetching = true
      exposeProcess.command = ["/usr/bin/timeout", "-k", "5", "30", exposePath]
      exposeProcess.running = true
    }
    if (integrityCheckEnabled && !integrityFetching) {
      integrityFetching = true
      integrityProcess.command = ["/usr/bin/timeout", "-k", "5", "30", integrityPath]
      integrityProcess.running = true
    }
    if (pkgbuildCheckEnabled && !pkgbuildFetching) {
      pkgbuildFetching = true
      pkgbuildProcess.command = ["/usr/bin/timeout", "-k", "5", "60", pkgbuildPath]
      pkgbuildProcess.running = true
    }
    if (extCheckEnabled && !extFetching) {
      extFetching = true
      extProcess.command = ["/usr/bin/timeout", "-k", "5", "240", extPath]
      extProcess.running = true
    }
    if (eolCheckEnabled && !eolFetching) {
      eolFetching = true
      eolProcess.command = ["/usr/bin/timeout", "-k", "5", "120", eolPath]
      eolProcess.running = true
    }
    if (weaponEnabled && !weaponFetching) {
      weaponFetching = true
      weaponProcess.command = ["/usr/bin/timeout", "-k", "5", "300", weaponPath]
      weaponProcess.running = true
    }
    if (postureCheckEnabled && !postureFetching) {
      postureFetching = true
      postureProcess.command = ["/usr/bin/timeout", "-k", "5", "30", posturePath]
      postureProcess.running = true
    }
    if (firmwareCheckEnabled && !firmwareFetching) {
      firmwareFetching = true
      firmwareProcess.command = ["/usr/bin/timeout", "-k", "5", "240", firmwarePath]
      firmwareProcess.running = true
    }
    // EPSS and ExploitDB read the CVE list from arch/kev's cache files, so
    // they must not launch until arch-fetch and kev-fetch have written them.
    epssStarted = false
    exploitdbStarted = false
    startDependentFetches()
    checkDigest()
    recordHistoryPoint()
  }

  // Starts epss-fetch/exploitdb-fetch once arch-fetch and kev-fetch (their
  // CVE-list sources) are no longer in flight. Called from refresh() to
  // cover the case where arch/kev are disabled or already idle, and from
  // applyArch/applyKev to cover the normal case where they're still running.
  function startDependentFetches() {
    if (archFetching || kevFetching) return
    if (epssEnabled && !epssFetching && !epssStarted) {
      epssStarted = true
      epssFetching = true
      epssProcess.command = ["/usr/bin/timeout", "-k", "5", "600", epssPath]
      epssProcess.running = true
    }
    if (exploitdbEnabled && !exploitdbFetching && !exploitdbStarted) {
      exploitdbStarted = true
      exploitdbFetching = true
      exploitdbProcess.command = ["/usr/bin/timeout", "-k", "5", "300", exploitdbPath]
      exploitdbProcess.running = true
    }
  }

  // --- weekly digest ----------------------------------------------------
  function checkDigest() {
    if (!digestEnabled || !stateLoaded) return
    var now = Date.now()
    if (lastDigestAt === 0) {
      // First run: establish a baseline rather than firing immediately —
      // same bootstrap-suppression idea used for regular notifications.
      lastDigestAt = now
      saveNotifyState()
      return
    }
    if (now - lastDigestAt < digestIntervalDays * 86400000) return

    var parts = []
    if (maliciousPackages.length > 0) parts.push(maliciousPackages.length + " malicious package")
    if (postureIssues > 0) parts.push(postureIssues + " host " + (postureIssues === 1 ? "issue" : "issues"))
    if (eolCount > 0) parts.push(eolCount + " end-of-life")
    if (extIssues > 0) parts.push(extIssues + " extension " + (extIssues === 1 ? "issue" : "issues"))
    if (pkgbuildIssues > 0) parts.push(pkgbuildIssues + " AUR script " + (pkgbuildIssues === 1 ? "warning" : "warnings"))
    if (integrityIssues > 0) parts.push("package files changed")
    if (badgeCount > 0) parts.push(badgeCount + " affected")
    if (kevCount > 0) parts.push(kevCount + " exploited")
    if (nvdRows.length > 0) parts.push(nvdRows.length + " recent CVE")
    if (alertRows.length > 0) parts.push(alertRows.length + " alert")
    if (osvRows.length > 0) parts.push(osvRows.length + " dev package/program")
    if (trivyRows.length > 0) parts.push(trivyRows.length + " container")
    if (failedSources.length > 0) parts.push("not checked: " + failedSources.join(", "))
    var body = parts.length > 0 ? parts.join(" · ") : "No threats matching the threshold — you are up to date"

    lastDigestAt = now
    saveNotifyState()
    sendNotification("Cyber Sentry — " + digestIntervalDays + "-day digest", body, false)
  }

  function applyArch(exitCode, out, err) {
    archFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "arch", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "arch-fetch exited " + exitCode }
    }
    archParsed = parsed
    initialized = true
    evaluateNotifications("arch")
    enrichedRowsDebounce.restart()
    refreshTimer.restart()
    startDependentFetches()
  }

  function applyKev(exitCode, out, err) {
    kevFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "kev", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "kev-fetch exited " + exitCode }
    }
    kevParsed = parsed
    initialized = true
    evaluateNotifications("kev")
    enrichedRowsDebounce.restart()
    refreshTimer.restart()
    startDependentFetches()
  }

  function applyNvd(exitCode, out, err) {
    nvdFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "nvd", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "nvd-fetch exited " + exitCode }
    }
    nvdParsed = parsed
    initialized = true
    evaluateNotifications("nvd")
    enrichedRowsDebounce.restart()
  }

  function applyAlerts(exitCode, out, err) {
    alertsFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "alerts", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "alerts-fetch exited " + exitCode }
    }
    alertsParsed = parsed
    initialized = true
    evaluateNotifications("alerts")
    enrichedRowsDebounce.restart()
  }

  function applyEpss(exitCode, out, err) {
    epssFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "epss", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "epss-fetch exited " + exitCode }
    }
    epssParsed = parsed
    initialized = true
    enrichedRowsDebounce.restart()
  }

  function applyExploitdb(exitCode, out, err) {
    exploitdbFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "exploitdb", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "exploitdb-fetch exited " + exitCode }
    }
    exploitdbParsed = parsed
    initialized = true
    enrichedRowsDebounce.restart()
  }

  function applyOsv(exitCode, out, err) {
    osvFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "osv", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "osv-fetch exited " + exitCode }
    }
    osvParsed = parsed
    initialized = true
    enrichedRowsDebounce.restart()
    notifyMaliciousPackages()
  }

  function applyGhsa(exitCode, out, err) {
    ghsaFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "ghsa", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "ghsa-fetch exited " + exitCode }
    }
    ghsaParsed = parsed
    initialized = true
    enrichedRowsDebounce.restart()
  }

  function applyNeedrestart(exitCode, out, err) {
    needrestartFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "needrestart", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "needrestart-fetch exited " + exitCode }
    }
    needrestartParsed = parsed
    initialized = true
  }

  function applyTrivy(exitCode, out, err) {
    trivyFetching = false
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      parsed = { ok: false, source: "trivy", error: parsed && parsed.error ? String(parsed.error) : detail !== "" ? detail : "trivy-fetch exited " + exitCode }
    }
    trivyParsed = parsed
    initialized = true
    enrichedRowsDebounce.restart()
  }

  function parseResult(source, exitCode, out) {
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (parsed && parsed.ok === true) return parsed
    return { ok: false, source: source, error: parsed && parsed.error ? String(parsed.error) : source + "-fetch exited " + exitCode }
  }

  function applyAur(exitCode, out) {
    aurFetching = false
    aurParsed = parseResult("aur", exitCode, out)
    notifyBadPackages()
  }

  function applyRestart(exitCode, out) {
    restartFetching = false
    restartParsed = parseResult("restart", exitCode, out)
  }

  function applyFirmware(exitCode, out) {
    firmwareFetching = false
    firmwareParsed = parseResult("firmware", exitCode, out)
  }

  function exportSbom() {
    if (sbomProcess.running) return
    sbomStatus = "Exporting…"
    sbomProcess.command = ["/usr/bin/timeout", "-k", "5", "120", sbomPath]
    sbomProcess.running = true
  }

  function applySbom(exitCode, out) {
    var r = parseResult("sbom", exitCode, out)
    sbomStatus = r.ok === true
      ? "Saved " + r.components + " packages" + (r.vulnerabilities > 0 ? " and " + r.vulnerabilities + " advisories" : "") + " to " + r.path
      : "Export failed: " + r.error
  }

  function applyExploited(exitCode, out) {
    exploitedFetching = false
    exploitedParsed = parseResult("exploited", exitCode, out)
    enrichedRowsDebounce.restart()
  }

  function applyBinaries(exitCode, out) {
    binFetching = false
    binParsed = parseResult("binaries", exitCode, out)
    enrichedRowsDebounce.restart()
    if (!stateLoaded || !notifyOnPrograms || !binauditEnabled) return
    // Once per program and advisory: a program is announced again only when
    // a new vulnerability turns up in it, not on every refresh.
    var fresh = SentryModel.newProgramFindings(binParsed, notified, severityThreshold)
    var now = Date.now()
    fresh.present.forEach(function(k) { notified[k] = now })
    if (fresh.present.length > 0) saveNotifyState()
    if (fresh.keys.length === 0) return
    sendNotification(fresh.programs.length === 1
        ? fresh.programs[0] + " has known vulnerabilities"
        : fresh.programs.length + " programs have known vulnerabilities",
      fresh.programs.join(", ") + ": libraries built into them have new advisories. Update or rebuild them — see the Dev tab",
      fresh.urgent)
  }

  function applyExpose(exitCode, out) {
    exposeFetching = false
    exposeParsed = parseResult("expose", exitCode, out)
  }

  function applyIntegrity(exitCode, out) {
    integrityFetching = false
    integrityParsed = parseResult("integrity", exitCode, out)
    if (!stateLoaded) return
    var changed = integrityRows.filter(function(r) { return r.id.indexOf("integrity:changed:") === 0 })
    var fresh = changed.filter(function(r) { return notified[r.id] === undefined })
    // Still-present items are re-stamped so the 7-day prune never re-announces them.
    changed.forEach(function(r) { notified[r.id] = Date.now() })
    if (changed.length > 0) saveNotifyState()
    if (fresh.length === 0) return
    sendNotification("Package files changed", "Some installed program or library files no longer match their package — see the Host tab", true)
  }

  // Re-stamps items that are still present, so the 7-day prune of the
  // notified list only forgets items that are gone, never re-announcing one
  // that has simply been there a week. Returns how many were stamped.
  function stampPresent(keys) {
    var now = Date.now()
    keys.forEach(function(k) { notified[k] = now })
    return keys.length
  }

  function applyPkgbuild(exitCode, out) {
    pkgbuildFetching = false
    pkgbuildParsed = parseResult("pkgbuild", exitCode, out)
    if (!stateLoaded) return
    var warned = pkgbuildRows.filter(function(r) { return r.status === "warn" })
    var fresh = warned.filter(function(r) { return notified[r.notifyKey || r.id] === undefined })
    if (stampPresent(warned.map(function(r) { return r.notifyKey || r.id })) > 0) saveNotifyState()
    if (fresh.length === 0) return
    sendNotification("AUR package to check", fresh.map(function(r) { return r.label }).join("\n"), true)
  }

  function applyExt(exitCode, out) {
    extFetching = false
    extParsed = parseResult("ext", exitCode, out)
    // Once per finding, remembered across restarts; malware is urgent.
    if (!stateLoaded) return
    var flagged = extRows.filter(function(r) { return r.id !== "ext:summary" && (r.status === "bad" || r.status === "warn") })
    var fresh = flagged.filter(function(r) { return notified[r.notifyKey || r.id] === undefined })
    if (stampPresent(flagged.map(function(r) { return r.notifyKey || r.id })) > 0) saveNotifyState()
    if (fresh.length === 0) return
    sendNotification(fresh.some(function(r) { return r.status === "bad" }) ? "Malicious extension found" : "Extension to check",
      fresh.map(function(r) { return r.label }).join("\n"), fresh.some(function(r) { return r.status === "bad" }))
  }

  function applyEol(exitCode, out) {
    eolFetching = false
    eolParsed = parseResult("eol", exitCode, out)
    notifyEol()
  }

  // Once per item that has gone end-of-life, remembered across restarts.
  function notifyEol() {
    if (!stateLoaded) return
    var warned = eolRows.filter(function(r) { return r.status === "warn" })
    var fresh = warned.filter(function(r) { return notified[r.id] === undefined })
    if (stampPresent(warned.map(function(r) { return r.id })) > 0) saveNotifyState()
    if (fresh.length === 0) return
    sendNotification("No longer getting security fixes",
      fresh.map(function(r) { return r.label.replace(/^End of life: /, "") }).join(", "), false)
  }

  function applyWeapon(exitCode, out) {
    weaponFetching = false
    weaponParsed = parseResult("weapon", exitCode, out)
    enrichedRowsDebounce.restart()
  }

  function applyPosture(exitCode, out) {
    postureFetching = false
    postureParsed = parseResult("posture", exitCode, out)
    notifyPosture()
  }

  // Records the current autostart entries as known, clearing the warning.
  function acceptPersistence() {
    if (postureFetching) return
    postureFetching = true
    postureProcess.command = ["/usr/bin/timeout", "-k", "5", "30", posturePath, "--accept"]
    postureProcess.running = true
  }

  // Once per "bad" finding and once per new autostart entry, remembered
  // across restarts. Plain warnings (Secure Boot off, etc.) never notify.
  function notifyPosture() {
    if (!stateLoaded) return
    var lines = [], present = []
    postureChecks.forEach(function(c) {
      if (c.status === "bad") {
        var key = "posture:" + c.id + ":" + c.detail
        if (notified[key] === undefined) lines.push(c.label + ": " + c.detail)
        present.push(key)
      } else if (c.id === "persistence" && c.status === "warn" && Array.isArray(c.entries)) {
        var fresh = c.entries.filter(function(e) { return notified["autostart:" + e] === undefined })
        c.entries.forEach(function(e) { present.push("autostart:" + e) })
        if (fresh.length > 0) lines.push("New autostart entries: " + fresh.join(", "))
      }
    })
    if (stampPresent(present) > 0) saveNotifyState()
    if (lines.length === 0) return
    sendNotification("Host check", lines.join("\n"), true)
  }

  // Tells you once per package, remembered across restarts.
  function notifyBadPackages() {
    if (!stateLoaded) return
    var fresh = badPackages.filter(function(h) { return notified["aur:" + h.name] === undefined })
    badPackages.forEach(function(h) { notified["aur:" + h.name] = Date.now() })
    if (fresh.length === 0) return
    saveNotifyState()
    sendNotification("Package on Arch's tampered list",
      fresh.map(function(h) { return h.name }).join(", "), true)
  }

  // Same once-per-package rule for dev packages OSV lists as malware. Not
  // gated on notifyOnAffected: installed malware is never optional to hear about.
  function notifyMaliciousPackages() {
    if (!stateLoaded) return
    var fresh = maliciousPackages.filter(function(p) { return notified["mal:" + p.key] === undefined })
    if (stampPresent(maliciousPackages.map(function(p) { return "mal:" + p.key })) > 0) saveNotifyState()
    if (fresh.length === 0) return
    sendNotification("Malicious package installed",
      fresh.map(function(p) { return p.ecosystem + " " + p.name + " " + p.version }).join(", "), true)
  }

  // --- notifications --------------------------------------------------------
  function evaluateNotifications(type) {
    // Bootstrap suppression: on the very first successful fetch, mark all items
    // seen silently — no notification flood.
    if (!bootstrapDone) {
      if (SentryModel.sourceOk(archParsed) && SentryModel.sourceOk(kevParsed)) {
        bootstrapDone = true
        var allRows = SentryModel.buildRows(archParsed, kevParsed, null, null, null, null, null)
        SentryModel.markAllSeen(allRows, notified, Date.now())
        saveNotifyState()
        return
      }
    }

    // A failed fetch yields no rows, which must not look like every item
    // disappearing — skip it so seen timestamps stay put.
    var parsedByType = { arch: archParsed, kev: kevParsed, nvd: nvdParsed, alerts: alertsParsed }
    if (!SentryModel.sourceOk(parsedByType[type])) return

    var now = Date.now()
    var prevSeenAt = notifySeenAt[type] || 0
    var candidates = []
    // Built fresh here rather than read from enrichedRows: enrichedRows is
    // now debounced (see its declaration above), so it can briefly lag the
    // source that just landed. Notification timing must not depend on that
    // debounce window, and buildRows() alone (no installMerge) is cheap.
    var rows = SentryModel.buildRows(archParsed, kevParsed, nvdParsed, alertsParsed, osvParsed, ghsaParsed, trivyParsed)
    if (type === "arch" && notifyOnAffected) {
      candidates = SentryModel.filterByThreshold(SentryModel.archRows(rows), severityThreshold)
    } else if (type === "kev" && notifyOnKev) {
      candidates = SentryModel.kevRows(rows)
    } else if (type === "nvd" && notifyOnNvd) {
      candidates = SentryModel.filterByThreshold(SentryModel.nvdRows(rows), severityThreshold)
    } else if (type === "alerts" && notifyOnAlerts) {
      candidates = SentryModel.alertRows(rows)
    }
    var fresh = SentryModel.newNotifiable(candidates, notified, prevSeenAt, notifyCooldownMs)
    // Refresh every still-present row, not just the fresh ones, so an item
    // that stays in the feed is never re-notified and the 7-day prune only
    // forgets items that have actually been gone that long.
    SentryModel.markAllSeen(candidates, notified, now)
    notifySeenAt[type] = now
    saveNotifyState()

    if (fresh.length === 0) return
    var isUrgent = false
    var text = SentryModel.notificationText(fresh[0])
    for (var i = 0; i < fresh.length; i++) {
      if (fresh[i].type === "arch" && SentryModel.severityRank(fresh[i].severity) >= 2) isUrgent = true
      if (fresh[i].type === "kev") isUrgent = true
      if (fresh[i].type === "nvd") isUrgent = true
    }
    if (fresh.length === 1) {
      sendNotification(text.headline, text.body, isUrgent)
    } else {
      var n = fresh.length
      var label = type === "arch" ? "affected advisories" : type === "kev" ? "exploited CVEs" : type === "nvd" ? "recent CVEs" : "vendor advisories"
      sendNotification(n + " new " + label,
        "Check the panel for details", isUrgent)
    }
  }

  function sendNotification(headline, body, isUrgent) {
    // DND suppresses the OS popup only — notified-state above is already
    // updated by the caller regardless, so ending the window doesn't cause
    // a backlog flood, and the badge/panel keep reflecting live data.
    if (dndEnabled && SentryModel.isWithinDnd(dndStart, dndEnd, new Date())) return
    notificationProcess.running = false
    // Absolute path, not ambient-PATH — this fires unattended on every
    // alert, unlike the click-gated actions elsewhere, so it gets the same
    // hardening the fetch scripts already apply to curl/jq/pacman.
    // No "-a" flag: this build of omarchy-notification-send doesn't
    // recognize it (only --app-name), and passing it swallows the
    // following args and makes the whole call exit 1 — every notification
    // was silently failing to send because of it.
    notificationProcess.command = ["/usr/bin/omarchy-notification-send", "--app-name", "sentry",
      "-u", isUrgent ? "critical" : "normal", "-g", shieldGlyph,
      SentryModel.notifyText(headline, 200), SentryModel.notifyText(body, 500)]
    notificationProcess.running = true
  }

  function applyNotifyState(raw) {
    var parsed
    try { parsed = JSON.parse(String(raw || "{}")) } catch (e) { parsed = {} }
    notified = (parsed && typeof parsed === "object" && parsed.notified) ? parsed.notified : ({})
    lastDigestAt = (parsed && typeof parsed === "object" && parsed.lastDigestAt) ? Number(parsed.lastDigestAt) || 0 : 0
    stateLoaded = true
  }

  function saveNotifyState() {
    if (!stateLoaded) return
    SentryModel.pruneNotified(notified, 7 * 86400000)
    notifyStateFile.setText(JSON.stringify({ notified: notified, lastDigestAt: lastDigestAt }, null, 2) + "\n")
  }

  // --- trend history ------------------------------------------------------
  function applyHistory(raw) {
    var parsed
    try { parsed = JSON.parse(String(raw || "[]")) } catch (e) { parsed = [] }
    history = Array.isArray(parsed) ? parsed : []
    historyLoaded = true
  }

  function recordHistoryPoint() {
    if (!historyLoaded || !initialized) return
    var last = history.length > 0 ? history[history.length - 1] : null
    var now = Date.now()
    if (last && now - new Date(last.t).getTime() < historyMinIntervalMs) return
    history = SentryModel.appendHistoryPoint(
      history, { t: new Date(now).toISOString(), badgeCount: badgeCount, kevCount: kevCount }, historyMaxPoints)
    historyFile.setText(JSON.stringify(history) + "\n")
  }

  // --- cve.org detail on demand ---------------------------------------------
  // Host-tab rows: the full result plus what it means and what to do. Uses
  // the same overlay as CVE details; nothing is fetched.
  function openHostDetail(row) {
    var d = SentryModel.hostDetail(row)
    cveProcess.running = false
    cveDetailFix = null
    cveDetailEvidence = ""
    cveDetailError = false
    cveDetailTitle = d.title
    cveDetailText = d.text
    hostDetailCommand = d.command
    cveDetailOpen = true
  }

  function openCveDetail(row) {
    hostDetailCommand = ""
    cveDetailFix = SentryModel.archFixState(row)
    var evidence = SentryModel.exploitEvidence(row)
    cveDetailEvidence = evidence.level > 0 ? "Exploitation: " + evidence.reason + "\n" : ""

    // OSV and Trivy findings always carry their full description/severity/
    // references straight from their own one-shot fetch call — no on-demand
    // cve.org lookup needed (and their ids, like GHSA-/PYSEC-/RUSTSEC- for
    // OSV or a non-CVE VulnerabilityID for Trivy, aren't CVE ids cve-fetch
    // could look up anyway). trivyRow() is deliberately field-shape-
    // compatible with osvRow() (ecosystem/packages/version line up the same
    // way) for exactly this shared path. GHSA rows get the same treatment
    // only when they have no CVE alias — a GHSA row that does have one falls
    // through to the normal cve.org lookup below instead, matching how NVD
    // rows (which it's merged alongside in Recent) work.
    var noCveGhsa = row && row.type === "ghsa" && !SentryModel.firstCve(row)
    var selfContained = row && (row.type === "osv" || row.type === "trivy")
    if (row && (selfContained || noCveGhsa)) {
      cveDetailTitle = selfContained
        ? (row.ecosystem + " · " + row.packages + " " + row.version + " · " + row.id)
        : row.id
      var refText = (row.references && row.references.length > 0)
        ? "\n\nReferences:\n" + row.references.join("\n") : ""
      cveDetailText = (row.description || "No description available.")
        + "\n\nSeverity: " + (row.severity || "UNKNOWN") + "\n" + cveDetailEvidence + refText
      cveDetailError = false
      cveDetailOpen = true
      cveProcess.running = false
      return
    }

    var cve = SentryModel.firstCve(row)

    if (!cve) {
      cveDetailTitle = (row && row.id) ? row.id : "No CVE"
      cveDetailText = "No CVE ID is associated with this advisory."
      cveDetailError = false
      cveDetailOpen = true
      cveProcess.running = false
      return
    }

    cveDetailTitle = row.type === "arch" ? (row.id + " · " + cve) : cve
    cveDetailText = "Loading " + cve + "…"
    cveDetailError = false
    cveDetailOpen = true

    cveProcess.running = false
    cveProcess.command = ["/usr/bin/timeout", "-k", "5", "60", cvePath, cve]
    cveProcess.running = true
  }

  function copyToClipboard(value) {
    if (!value) return
    Util.execDetached("printf %s " + Util.shellQuote(value) + " | wl-copy")
  }

  // Every tab's empty state should say so distinctly when the search box is
  // why the list is empty, rather than showing a feed-specific "all clear"/
  // "disabled" message that would otherwise be misleading during a search.
  function noMatchText(fallback) {
    return searchQuery !== "" ? ("No matches for \"" + searchQuery + "\"") : fallback
  }

  // Plain-text summary of whatever's currently in the CVE detail overlay —
  // title, then the same description/severity/references text already
  // shown on screen (built once, generically, in openCveDetail/
  // applyCveDetail, regardless of source), plus the fix command when one's
  // available. Meant for pasting into a writeup, ticket, or chat, not for
  // machine parsing — hence plain text, not JSON.
  function buildCveReport() {
    var parts = [cveDetailTitle, "", cveDetailText]
    if (cveDetailFix !== null) {
      parts.push("")
      parts.push("Fix: " + cveDetailFix.command
        + " (" + cveDetailFix.packages + " → " + cveDetailFix.version + ")")
    }
    if (hostDetailCommand !== "") parts.push("", "Command: " + hostDetailCommand)
    return parts.join("\n")
  }

  function applyInstalled(out) {
    // A failed pacman call must not wipe a good list.
    if (String(out || "").trim() === "") return
    var map = ({})
    var list = SentryModel.parsePackageList(out)
    for (var i = 0; i < list.length; i++) map[list[i].name] = list[i].version
    installedMap = map
    enrichedRowsDebounce.restart()
  }

  function applyCveDetail(exitCode, out, err) {
    var parsed = null
    if (exitCode === 0) {
      try { parsed = JSON.parse(String(out || "")) } catch (e) { parsed = null }
    }
    if (!parsed || parsed.ok !== true) {
      var detail = String(err || "").replace(/\s+/g, " ").replace(/^\s+|\s+$/g, "")
      cveDetailText = detail !== "" ? detail : "Could not load details (exit " + exitCode + ")"
      cveDetailError = true
      return
    }
    cveDetailError = false
    cveDetailText = String(parsed.description || "No description available.") + "\n\n"
      + (parsed.severity ? "Severity: " + parsed.severity + (parsed.score ? " (" + parsed.score + ")" : "") + "\n" : "")
      + SentryModel.ssvcText(parsed.ssvc)
      + cveDetailEvidence
      + (parsed.references && parsed.references.length > 0
          ? "\nReferences:\n" + parsed.references.join("\n") : "")
  }

  // --- lifecycle ------------------------------------------------------------
  Component.onCompleted: {
    configFile.reload()
    notifyStateFile.reload()
    historyFile.reload()
    refreshInstalled()
    refreshTimer.start()
    refresh()
  }

  onPausedChanged: {
    if (paused) refreshTimer.stop()
    else {
      refreshTimer.restart()
      refresh()
    }
  }

  onOpenedChanged: {
    if (opened) {
      // Opening the popup (bar click, IPC) while popped out docks the
      // content back into it, so the popup is never empty.
      if (poppedOut) poppedOut = false
      if (!initialized) refresh()
      refreshTimer.restart()
    }
  }

  onPoppedOutChanged: {
    if (poppedOut) {
      if (!dockedParent) dockedParent = keyCatcher.parent
      if (opened) close()
      keyCatcher.parent = popoutContent
      scheduleListHeight()
      Qt.callLater(function() { if (root.poppedOut) keyCatcher.forceActiveFocus() })
      if (!initialized) refresh()
      refreshTimer.restart()
    } else {
      if (dockedParent) keyCatcher.parent = dockedParent
      listHeight = dockedListHeight
    }
  }

  // Window height minus everything in the panel that isn't the tab list.
  // Only the active tab's view has height, so the rest of the column is
  // column height minus listHeight. Run deferred: the column lays out late,
  // and a second pass with the settled height changes nothing, so it stops.
  function scheduleListHeight() { Qt.callLater(updateListHeight) }
  function updateListHeight() {
    if (!poppedOut) return
    var chrome = column.implicitHeight - listHeight
    var h = Math.max(minListHeight, Math.floor(scroll.height - chrome))
    if (Math.abs(h - listHeight) >= 1) listHeight = h
  }

  Connections {
    target: column
    enabled: root.poppedOut
    function onImplicitHeightChanged() { root.scheduleListHeight() }
  }
  onActiveTabChanged: scheduleListHeight()

  FloatingWindow {
    id: popoutWindow
    visible: root.poppedOut
    title: "Cyber Sentry"
    color: Commons.Color.popups.background
    implicitWidth: Math.round(Style.space(760) + 2 * Style.spacing.popupPadding)
    implicitHeight: Math.round(Style.space(720))
    minimumSize: Qt.size(Math.round(Style.space(480)), Math.round(Style.space(420)))

    // Closed by the compositor (window close keybind): back to the bar.
    onVisibleChanged: if (!visible && root.poppedOut) root.poppedOut = false

    Item {
      id: popoutContent
      anchors.fill: parent
      anchors.margins: Style.spacing.popupPadding
      LayoutMirroring.enabled: Commons.I18n.rightToLeft
      LayoutMirroring.childrenInherit: true
      onHeightChanged: root.scheduleListHeight()
    }
  }

  onNotifyOnAffectedChanged: saveNotifyState()
  onNotifyOnKevChanged: saveNotifyState()

  // --- persistence ----------------------------------------------------------
  FileView {
    id: configFile
    path: root.configPath
    watchChanges: false
    atomicWrites: true
    printErrors: false
    onLoaded: root.applyUserConfig(text())
    onLoadFailed: root.applyUserConfig("{}")
  }

  FileView {
    id: notifyStateFile
    path: root.notifyStatePath
    watchChanges: false
    atomicWrites: true
    printErrors: false
    onLoaded: root.applyNotifyState(text())
    onLoadFailed: root.applyNotifyState("{}")
  }

  FileView {
    id: historyFile
    path: root.historyPath
    watchChanges: false
    atomicWrites: true
    printErrors: false
    onLoaded: root.applyHistory(text())
    onLoadFailed: root.applyHistory("[]")
  }

  // --- background processes ---------------------------------------------------
  Process {
    id: archProcess
    running: false
    command: []
    stdout: StdioCollector { id: archStdout; waitForEnd: true }
    stderr: StdioCollector { id: archStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyArch(exitCode, archStdout.text, archStderr.text) }
  }

  Process {
    id: kevProcess
    running: false
    command: []
    stdout: StdioCollector { id: kevStdout; waitForEnd: true }
    stderr: StdioCollector { id: kevStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyKev(exitCode, kevStdout.text, kevStderr.text) }
  }

  Process {
    id: nvdProcess
    running: false
    command: []
    stdout: StdioCollector { id: nvdStdout; waitForEnd: true }
    stderr: StdioCollector { id: nvdStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyNvd(exitCode, nvdStdout.text, nvdStderr.text) }
  }

  Process {
    id: alertsProcess
    running: false
    command: []
    stdout: StdioCollector { id: alertsStdout; waitForEnd: true }
    stderr: StdioCollector { id: alertsStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyAlerts(exitCode, alertsStdout.text, alertsStderr.text) }
  }

  Process {
    id: epssProcess
    running: false
    command: []
    stdout: StdioCollector { id: epssStdout; waitForEnd: true }
    stderr: StdioCollector { id: epssStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyEpss(exitCode, epssStdout.text, epssStderr.text) }
  }

  Process {
    id: exploitdbProcess
    running: false
    command: []
    stdout: StdioCollector { id: exploitdbStdout; waitForEnd: true }
    stderr: StdioCollector { id: exploitdbStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyExploitdb(exitCode, exploitdbStdout.text, exploitdbStderr.text) }
  }

  Process {
    id: osvProcess
    running: false
    command: []
    // Same private-module rule as the program check: never send them.
    environment: ({ SENTRY_SKIP_PRIVATE: root.binauditSkipPrivate ? "1" : "0",
                    SENTRY_OSV_UNCONFIRMED: root.osvSendUnconfirmed ? "1" : "0",
                    SENTRY_PRIVATE_PATTERNS: root.binauditPrivatePatterns })
    stdout: StdioCollector { id: osvStdout; waitForEnd: true }
    stderr: StdioCollector { id: osvStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyOsv(exitCode, osvStdout.text, osvStderr.text) }
  }

  Process {
    id: ghsaProcess
    running: false
    command: []
    stdout: StdioCollector { id: ghsaStdout; waitForEnd: true }
    stderr: StdioCollector { id: ghsaStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyGhsa(exitCode, ghsaStdout.text, ghsaStderr.text) }
  }

  Process {
    id: needrestartProcess
    running: false
    command: []
    stdout: StdioCollector { id: needrestartStdout; waitForEnd: true }
    stderr: StdioCollector { id: needrestartStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyNeedrestart(exitCode, needrestartStdout.text, needrestartStderr.text) }
  }

  Process {
    id: trivyProcess
    running: false
    command: []
    stdout: StdioCollector { id: trivyStdout; waitForEnd: true }
    stderr: StdioCollector { id: trivyStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyTrivy(exitCode, trivyStdout.text, trivyStderr.text) }
  }

  Process {
    id: cveProcess
    running: false
    command: []
    stdout: StdioCollector { id: cveStdout; waitForEnd: true }
    stderr: StdioCollector { id: cveStderr; waitForEnd: true }
    onExited: function(exitCode) { root.applyCveDetail(exitCode, cveStdout.text, cveStderr.text) }
  }

  Process {
    id: installedProcess
    running: false
    command: []
    stdout: StdioCollector { id: installedStdout; waitForEnd: true }
    onExited: root.applyInstalled(installedStdout.text)
  }

  // Foreign/AUR packages: `pacman -Qm` is the exact set Arch Security
  // Tracker's per-package/per-version correlation can never cover, since it
  // only tracks official [core]/[extra] repo packages.
  Process {
    id: aurProcess
    running: false
    command: []
    stdout: StdioCollector { id: aurStdout; waitForEnd: true }
    onExited: {
      root.aurPackages = SentryModel.sortByName(SentryModel.parsePackageList(aurStdout.text))
    }
  }

  // Flatpak apps: sandboxed, entirely outside pacman, so Arch Security
  // Tracker has no visibility into them either — same "uncovered" bucket
  // as AUR packages, for the same underlying reason.
  Process {
    id: flatpakProcess
    running: false
    command: []
    stdout: StdioCollector { id: flatpakStdout; waitForEnd: true }
    onExited: {
      root.flatpakPackages = SentryModel.sortByName(SentryModel.parseFlatpakList(flatpakStdout.text))
    }
  }

  Process {
    id: fixProcess
    running: false
    command: []
    stdout: StdioCollector { id: fixStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyFix(exitCode, fixStdout.text) }
  }

  // Any install, update or removal writes here, so patched items clear soon
  // after an update instead of at the next scheduled check.
  FileView {
    path: "/var/log/pacman.log"
    watchChanges: true
    preload: false
    printErrors: false
    onFileChanged: pacmanDebounce.restart()
  }

  Timer {
    id: pacmanDebounce
    interval: 5000
    repeat: false
    onTriggered: root.refresh()
  }

  Process {
    id: aurListProcess
    running: false
    command: []
    stdout: StdioCollector { id: aurListStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyAur(exitCode, aurListStdout.text) }
  }

  Process {
    id: restartProcess
    running: false
    command: []
    stdout: StdioCollector { id: restartStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyRestart(exitCode, restartStdout.text) }
  }

  // The VulnCheck token travels in the environment, never the command line,
  // which every user on the machine can read.
  Process {
    id: sbomProcess
    running: false
    command: []
    stdout: StdioCollector { id: sbomStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applySbom(exitCode, sbomStdout.text) }
  }

  Process {
    id: exploitedProcess
    running: false
    command: []
    environment: ({ VULNCHECK_TOKEN: root.vulncheckToken, SENTRY_EUVD: root.euvdEnabled ? "1" : "0" })
    stdout: StdioCollector { id: exploitedStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyExploited(exitCode, exploitedStdout.text) }
  }

  Process {
    id: binProcess
    running: false
    command: []
    environment: ({ SENTRY_SKIP_PRIVATE: root.binauditSkipPrivate ? "1" : "0",
      SENTRY_GOVULNCHECK: root.binauditGovulncheck ? "1" : "0",
                    SENTRY_OSV_UNCONFIRMED: root.osvSendUnconfirmed ? "1" : "0",
                    SENTRY_PRIVATE_PATTERNS: root.binauditPrivatePatterns })
    stdout: StdioCollector { id: binStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyBinaries(exitCode, binStdout.text) }
  }

  Process {
    id: exposeProcess
    running: false
    command: []
    stdout: StdioCollector { id: exposeStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyExpose(exitCode, exposeStdout.text) }
  }

  Process {
    id: integrityProcess
    running: false
    command: []
    stdout: StdioCollector { id: integrityStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyIntegrity(exitCode, integrityStdout.text) }
  }

  Process {
    id: pkgbuildProcess
    running: false
    command: []
    stdout: StdioCollector { id: pkgbuildStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyPkgbuild(exitCode, pkgbuildStdout.text) }
  }

  Process {
    id: extProcess
    running: false
    command: []
    stdout: StdioCollector { id: extStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyExt(exitCode, extStdout.text) }
  }

  Process {
    id: eolProcess
    running: false
    command: []
    stdout: StdioCollector { id: eolStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyEol(exitCode, eolStdout.text) }
  }

  Process {
    id: weaponProcess
    running: false
    command: []
    stdout: StdioCollector { id: weaponStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyWeapon(exitCode, weaponStdout.text) }
  }

  Process {
    id: postureProcess
    running: false
    command: []
    stdout: StdioCollector { id: postureStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyPosture(exitCode, postureStdout.text) }
  }

  Process {
    id: firmwareProcess
    running: false
    command: []
    stdout: StdioCollector { id: firmwareStdout; waitForEnd: true }
    onExited: function(exitCode) { root.applyFirmware(exitCode, firmwareStdout.text) }
  }

  Process {
    id: notificationProcess
    running: false
    command: []
    stdout: StdioCollector { id: notificationStdout; waitForEnd: true }
    onExited: {
      if (String(notificationStdout.text).replace(/\s+/g, "") === "default") root.open()
    }
  }

  Timer {
    id: refreshTimer
    interval: root.refreshIntervalMs
    repeat: true
    onTriggered: root.refresh()
  }

  // Coalesces a burst of fetch-source completions (unpause and startup both
  // fire ~9 sources concurrently) into a single enrichedRows recompute. See
  // the comment on enrichedRows above for why this exists.
  Timer {
    id: enrichedRowsDebounce
    interval: 200
    repeat: false
    onTriggered: root.recomputeEnrichedRows()
  }

  // --- bar button + badge ----------------------------------------------------
  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.shieldGlyph
    dimmed: !root.initialized || root.paused || root.unknownState
    active: root.badgeVisible
    activeColor: root.urgent
    tooltipText: SentryModel.safeText(root.summary)

    onPressed: function(buttonCode) {
      if (buttonCode === Qt.MiddleButton) {
        root.refresh()
        return
      }
      root.toggle()
    }

    Rectangle {
      id: badge
      visible: root.badgeVisible || root.unknownState
      anchors.horizontalCenter: parent.horizontalCenter
      anchors.verticalCenter: parent.verticalCenter
      // On a vertical bar a wide count ("99?") would cross the bar's edge.
      anchors.horizontalCenterOffset: root.vertical
        ? Math.max(0, Math.min(button.opticalSize / 2 - Style.space(1), (button.width - width) / 2))
        : button.opticalSize / 2 - Style.space(1)
      anchors.verticalCenterOffset: -(button.opticalSize / 2 - Style.space(2))
      height: badgeLabel.implicitHeight + Style.spaceReal(1)
      width: Math.max(height, badgeLabel.implicitWidth + Style.spaceReal(3))
      radius: height / 2
      color: root.badgeVisible ? root.urgent : root.mutedColor
      border.width: 1
      border.color: Commons.Color.bar.background

      Text {
        textFormat: Text.PlainText
        id: badgeLabel
        anchors.centerIn: parent
        text: (root.badgeVisible ? String(root.totalBadge) : "") + (root.unknownState ? "?" : "")
        color: Commons.Color.background
        font.family: root.fontFamily
        font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.78))
        font.bold: true
      }
    }
  }

  // --- panel -------------------------------------------------------------------
  KeyboardPanel {
    id: popup
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    padding: Style.spacing.popupPadding
    // Widened from 480 to 760 so all 7 tabs fit on one line without
    // relying on the tab row's own horizontal scroll to reach the last
    // couple — that scroll still exists as a fallback for narrower themes.
    contentWidth: popup.fittedContentWidth(Style.space(760))
    contentHeight: popup.fittedContentHeight(column.implicitHeight, Style.space(580))

    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      // Keys.priority: BeforeItem means this handler normally gets every
      // keystroke first, even while searchField has focus — without this,
      // typing "r" into the search box would trigger the refresh shortcut
      // instead of the letter "r". This is the documented escape hatch
      // (see PanelKeyCatcher.qml's own comment).
      blocked: searchField.activeFocus
      onCloseRequested: root.poppedOut ? (root.poppedOut = false) : root.close()
      onTabRequested: function(direction) {
        if (direction > 0) root.activeTab = Math.min(7, root.activeTab + 1)
        else root.activeTab = Math.max(0, root.activeTab - 1)
      }
      onTextKey: function(text) {
        var key = text.toLowerCase()
        if (key === "r") root.refresh()
        else if (key === "p") root.saveConfig({ paused: !root.paused })
        else if (key === "1") root.activeTab = 0
        else if (key === "2") root.activeTab = 1
        else if (key === "3") root.activeTab = 2
        else if (key === "4") root.activeTab = 3
        else if (key === "5") root.activeTab = 4
        else if (key === "6") root.activeTab = 5
        else if (key === "7") root.activeTab = 6
        else if (key === "8") root.activeTab = 7
        else if (key === "q" && root.cveDetailOpen) root.cveDetailOpen = false
        else if (key === "o") root.poppedOut = !root.poppedOut
      }

      Flickable {
        id: scroll
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.y + column.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        interactive: contentHeight > height

        Column {
          id: column
          y: 0
          width: scroll.width
          spacing: Style.space(12)

          PanelHero {
            title: "Cyber Sentry"
            meta: root.summary
            foreground: root.foreground
            fontFamily: root.fontFamily
            iconOpacity: 1
            iconComponent: Component {
              Text {
                textFormat: Text.PlainText
                text: root.shieldGlyph
                color: root.badgeVisible ? root.urgent : root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.display
              }
            }
            trailingControl: Component {
              Row {
                spacing: Style.space(8)

                // In the header so it is always in view: the footer is
                // below the fold once the popup reaches its height cap.
                Button {
                  anchors.verticalCenter: parent.verticalCenter
                  text: root.poppedOut ? root.dockGlyph : root.popoutGlyph
                  tooltipText: root.poppedOut ? "Back to the bar (O)" : "Open in a window (O)"
                  bordered: true
                  foreground: root.foreground
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.poppedOut = !root.poppedOut
                }

                ToggleSwitch {
                  id: pauseSwitch
                  anchors.verticalCenter: parent.verticalCenter
                  checked: root.paused
                  foreground: root.foreground
                  accent: root.urgent
                  onToggled: root.saveConfig({ paused: !root.paused })
                  PanelToolTip {
                    visible: pauseSwitch.containsMouse
                    text: root.paused ? "Resume sentry" : "Pause sentry"
                    fontFamily: root.fontFamily
                  }
                }
              }
            }
          }

          Sparkline {
            id: trendSparkline
            visible: root.showTrend && root.history.length >= 2
            width: parent.width
            height: Style.space(28)
            points: SentryModel.sparklinePoints(root.history, width, height, 3)
            lineColor: root.accentColor
            PanelToolTip {
              visible: trendSparklineArea.containsMouse
              text: "Affected-package count over time"
              fontFamily: root.fontFamily
            }
            MouseArea {
              id: trendSparklineArea
              anchors.fill: parent
              hoverEnabled: true
            }
          }

          // Source status pills
          Row {
            width: parent.width
            spacing: Style.space(6)

            StatusPill { pillLabel: "ARCH"; pillState: root.archStatusLabel }
            StatusPill { pillLabel: "KEV"; pillState: root.kevStatusLabel }
            StatusPill { pillLabel: "NVD"; pillState: root.nvdStatusLabel }
            StatusPill { pillLabel: "EPSS"; pillState: root.epssStatusLabel }

            Item { width: 1; height: 1 }

            Text {
              textFormat: Text.PlainText
              anchors.verticalCenter: parent.verticalCenter
              text: root.initialized ? ("checked " + root.lastUpdatedText) : ""
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }
          }

          // Flow (not Row) — six pills no longer fit on one line at the
          // panel's width, and unlike the tab row these are glanceable
          // status, not something worth requiring a scroll to see the rest.
          Flow {
            width: parent.width
            spacing: Style.space(6)

            StatusPill { pillLabel: "EDB"; pillState: root.exploitdbStatusLabel }
            StatusPill { pillLabel: "EUVD"; pillState: root.checkLabel(root.exploitedEnabled, root.exploitedFetching, root.exploitedParsed) }
            StatusPill { pillLabel: "MSF"; pillState: root.checkLabel(root.weaponEnabled, root.weaponFetching, root.weaponParsed) }
            StatusPill { pillLabel: "ALERT"; pillState: root.alertsStatusLabel }
            StatusPill { pillLabel: "OSV"; pillState: root.osvStatusLabel }
            StatusPill { pillLabel: "GHSA"; pillState: root.ghsaStatusLabel }
            StatusPill { pillLabel: "KERNEL"; pillState: root.needrestartStatusLabel }
            StatusPill { pillLabel: "TRIVY"; pillState: root.trivyStatusLabel }
            StatusPill { pillLabel: "AUR"; pillState: root.checkLabel(root.aurCheckEnabled, root.aurFetching, root.aurParsed) }
            StatusPill { pillLabel: "RESTART"; pillState: root.checkLabel(root.restartCheckEnabled, root.restartFetching, root.restartParsed) }
            StatusPill { pillLabel: "FIRMWARE"; pillState: root.checkLabel(root.firmwareCheckEnabled, root.firmwareFetching, root.firmwareParsed) }
            StatusPill { pillLabel: "HOST"; pillState: root.checkLabel(root.postureCheckEnabled, root.postureFetching, root.postureParsed) }
            StatusPill { pillLabel: "EOL"; pillState: root.checkLabel(root.eolCheckEnabled, root.eolFetching, root.eolParsed) }
            StatusPill { pillLabel: "EXT"; pillState: root.checkLabel(root.extCheckEnabled, root.extFetching, root.extParsed) }
            StatusPill { pillLabel: "PROGRAMS"; pillState: root.checkLabel(root.binauditEnabled, root.binFetching, root.binParsed) }
            StatusPill { pillLabel: "SERVICES"; pillState: root.checkLabel(root.exposeCheckEnabled, root.exposeFetching, root.exposeParsed) }
            StatusPill { pillLabel: "INTEGRITY"; pillState: root.checkLabel(root.integrityCheckEnabled, root.integrityFetching, root.integrityParsed) }
            StatusPill { pillLabel: "PKGBUILD"; pillState: root.checkLabel(root.pkgbuildCheckEnabled, root.pkgbuildFetching, root.pkgbuildParsed) }
          }

          // The "N AUR/Flatpak packages not tracked..." banner that used to
          // live here was removed — the Foreign tab's own "Foreign (N)"
          // count in the tab bar already communicates this, and having
          // both said the same thing twice.

          Text {
            textFormat: Text.PlainText
            width: parent.width
            visible: root.kernelNeedsReboot
            wrapMode: Text.Wrap
            text: "Kernel updated since last boot — reboot to actually run it"
            color: root.urgent
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            font.bold: true
          }

          Text {
            textFormat: Text.PlainText
            width: parent.width
            visible: text !== ""
            wrapMode: Text.Wrap
            text: {
              var lines = []
              if (root.maliciousPackages.length > 0) lines.push("Malicious package installed — remove it and rotate any credentials it could reach: "
                + root.maliciousPackages.map(function(p) { return p.ecosystem + " " + p.name + " " + p.version + " (" + p.ids.join(", ") + ")" }).join("; "))
              if (root.badPackages.length > 0) lines.push("On Arch's list of tampered AUR packages: "
                + root.badPackages.map(function(h) { return h.name + " (installed " + h.installed + ")" }).join(", "))
              if (root.stalePrograms.length > 0) lines.push("Restart to finish updating: " + root.stalePrograms.join(", "))
              if (root.firmwareUpdates.length > 0) lines.push("Firmware updates: "
                + root.firmwareUpdates.map(function(u) { return u.name + " " + u.next }).join(", ") + " (run: fwupdmgr update)")
              return lines.join("\n")
            }
            color: root.badPackages.length > 0 || root.maliciousPackages.length > 0 ? root.urgent : root.foreground
            font.family: root.fontFamily
            font.pixelSize: Style.font.caption
            font.bold: true
          }

          TextField {
            id: searchField
            width: parent.width
            placeholderText: "Search…"
            text: root.searchQuery
            verticalPadding: Style.space(4)
            onTextChanged: root.searchQuery = text
            // keyCatcher is blocked while this has focus (see its own
            // comment), so Escape reaches here instead of closing the
            // panel — clear and drop focus instead, so the panel's own
            // Escape-to-close still works on a second press.
            Keys.onEscapePressed: function(event) {
              text = ""
              focus = false
              event.accepted = true
            }
          }

          // Tab row — seven tabs no longer fit the panel width, so this
          // scrolls horizontally rather than wrapping or clipping (a plain
          // Row silently clipped the last two tabs off-screen).
          Flickable {
            id: tabRowFlick
            width: parent.width
            height: tabRow.implicitHeight
            contentWidth: tabRow.implicitWidth
            contentHeight: height
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            flickableDirection: Flickable.HorizontalFlick

            Row {
              id: tabRow
              spacing: Style.space(4)

              TabButton {
                tabLabel: "System (" + root.systemRows.length + ")"
                tabActive: root.activeTab === 0
                onClicked: root.activeTab = 0
              }
              TabButton {
                tabLabel: "Exploited (" + root.kevCount + ")"
                tabActive: root.activeTab === 1
                onClicked: root.activeTab = 1
              }
              TabButton {
                tabLabel: "Recent (" + root.nvdRows.length + ")"
                tabActive: root.activeTab === 2
                onClicked: root.activeTab = 2
              }
              TabButton {
                tabLabel: "Alerts (" + root.alertRows.length + ")"
                tabActive: root.activeTab === 3
                onClicked: root.activeTab = 3
              }
              TabButton {
                tabLabel: "Foreign (" + root.foreignFiltered.length + ")"
                tabActive: root.activeTab === 4
                onClicked: root.activeTab = 4
              }
              TabButton {
                tabLabel: "Dev (" + root.osvRows.length + ")"
                tabActive: root.activeTab === 5
                onClicked: root.activeTab = 5
              }
              TabButton {
                tabLabel: "Containers (" + root.trivyRows.length + ")"
                tabActive: root.activeTab === 6
                onClicked: root.activeTab = 6
              }
              TabButton {
                tabLabel: "Host (" + root.hostIssues + ")"
                tabActive: root.activeTab === 7
                onClicked: root.activeTab = 7
              }
            }
          }

          // --- System tab ----------------------------------------------------
          Rectangle {
            id: systemView
            width: parent.width
            visible: root.activeTab === 0
            height: root.activeTab === 0 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            Column {
              id: fixBanner
              visible: root.fixSummary.fixable > 0
              width: parent.width
              spacing: Style.space(2)

              Row {
                width: parent.width
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  anchors.verticalCenter: parent.verticalCenter
                  text: root.fixSummary.fixable + " of " + root.fixSummary.total
                    + " affected packages are cleared by running:"
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  font.bold: true
                }
              }

              Row {
                width: parent.width
                spacing: Style.space(6)

                Text {
                  textFormat: Text.PlainText
                  anchors.verticalCenter: parent.verticalCenter
                  text: "sudo pacman -Syu"
                  color: root.foreground
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  font.bold: true
                }

                Button {
                  text: "Copy"
                  tooltipText: "Copy command to clipboard"
                  bordered: true
                  foreground: root.foreground
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.copyToClipboard("sudo pacman -Syu")
                }

                Button {
                  visible: root.bar !== null
                  text: "Run in terminal"
                  tooltipText: "Open a floating terminal to run it"
                  bordered: true
                  foreground: root.foreground
                  fontFamily: root.fontFamily
                  fontSize: Style.font.caption
                  onClicked: root.bar.run("omarchy-launch-floating-terminal-with-presentation "
                    + Util.shellQuote("sudo pacman -Syu"))
                }
              }
            }

            ListView {
              id: systemList
              anchors.top: fixBanner.visible ? fixBanner.bottom : parent.top
              anchors.topMargin: fixBanner.visible ? Style.space(6) : 0
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.bottom: parent.bottom
              clip: true
              model: root.systemRows
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: ArchRowDelegate {
                width: systemList.width
                onSelected: root.openCveDetail(modelData)
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.archEnabled
              text: "Arch feed is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.archEnabled && root.archParsed !== null && !SentryModel.sourceOk(root.archParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "Arch feed unavailable: " + SentryModel.sourceError(root.archParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.archEnabled && (root.archParsed === null || SentryModel.sourceOk(root.archParsed))
                && systemList.count === 0 && root.initialized
              text: !root.initialized ? "Loading…" : root.archParsed && root.archParsed.failed > 0
                ? root.archParsed.failed + " Arch entries were unreadable, so this result is incomplete" : root.noMatchText("No affected advisories on your installed packages — you are up to date")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          // --- Exploited tab ---------------------------------------------------
          Rectangle {
            id: kevView
            width: parent.width
            visible: root.activeTab === 1
            height: root.activeTab === 1 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: kevList
              anchors.fill: parent
              clip: true
              model: root.kevFiltered
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: KevRowDelegate {
                width: kevList.width
                onSelected: root.openCveDetail(modelData)
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.kevEnabled
              text: "KEV feed is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.kevEnabled && root.kevParsed !== null && !SentryModel.sourceOk(root.kevParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "KEV feed unavailable: " + SentryModel.sourceError(root.kevParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.kevEnabled && (root.kevParsed === null || SentryModel.sourceOk(root.kevParsed))
                && kevList.count === 0 && root.initialized
              text: !root.initialized ? "Loading…" : root.noMatchText("No exploited vulnerabilities matching filters")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          // --- Recent (NVD) tab -----------------------------------------------
          Rectangle {
            id: nvdView
            width: parent.width
            visible: root.activeTab === 2
            height: root.activeTab === 2 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: nvdList
              anchors.fill: parent
              clip: true
              model: root.nvdRows
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: NvdRowDelegate {
                width: nvdList.width
                onSelected: root.openCveDetail(modelData)
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.nvdEnabled
              text: "NVD feed is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.nvdEnabled && root.nvdParsed !== null && !SentryModel.sourceOk(root.nvdParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "NVD feed unavailable: " + SentryModel.sourceError(root.nvdParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.nvdEnabled && (root.nvdParsed === null || SentryModel.sourceOk(root.nvdParsed))
                && nvdList.count === 0 && root.initialized
              text: !root.initialized ? "Loading…" : root.noMatchText("No recent High/Critical CVEs")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          // --- Alerts tab ------------------------------------------------------
          Rectangle {
            id: alertsView
            width: parent.width
            visible: root.activeTab === 3
            height: root.activeTab === 3 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: alertsList
              anchors.fill: parent
              clip: true
              model: root.alertRows
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: AlertRowDelegate {
                width: alertsList.width
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.alertsEnabled
              text: "Alerts feed is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.alertsEnabled && root.alertsParsed !== null && !SentryModel.sourceOk(root.alertsParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "Alerts feed unavailable: " + SentryModel.sourceError(root.alertsParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.alertsEnabled && (root.alertsParsed === null || SentryModel.sourceOk(root.alertsParsed))
                && alertsList.count === 0 && root.initialized
              text: !root.initialized ? "Loading…" : root.noMatchText("No recent vendor advisories")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          // --- Foreign tab (AUR + Flatpak) --------------------------------------
          Rectangle {
            id: aurView
            readonly property real panelHeight: root.listHeight

            width: parent.width
            visible: root.activeTab === 4
            height: root.activeTab === 4 ? panelHeight : 0
            radius: Style.space(6)
            color: "transparent"

            Column {
              width: parent.width
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                id: aurHeader
                width: parent.width
                wrapMode: Text.Wrap
                text: "Installed from the AUR, a foreign repo, or Flatpak — Arch Security Tracker only tracks official [core]/[extra] packages and has no visibility into Flatpak's sandboxed runtimes either, so none of these are covered by its per-package correlation. Check each package's AUR page, upstream project, or Flathub listing for advisories."
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }

              ListView {
                id: aurList
                width: parent.width
                height: aurView.panelHeight - aurHeader.implicitHeight - Style.space(6)
                clip: true
                model: root.foreignFiltered
                spacing: Style.space(3)
                cacheBuffer: Style.space(60)

                delegate: ForeignRowDelegate {
                  width: aurList.width
                }
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.foreignFiltered.length === 0
              text: root.foreignCount === 0 ? "No AUR or Flatpak packages installed" : root.noMatchText("")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          // --- Dev tab (OSV.dev: pip/npm/cargo/go global installs) -----------
          Rectangle {
            id: osvView
            width: parent.width
            visible: root.activeTab === 5
            height: root.activeTab === 5 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: osvList
              anchors.fill: parent
              clip: true
              model: root.osvRows
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: OsvRowDelegate {
                width: osvList.width
                onSelected: root.openCveDetail(modelData)
              }

              // What was not fully checked (package limit, old Go, private modules).
              footer: Text {
                textFormat: Text.PlainText
                readonly property string note: [root.osvEnabled ? SentryModel.osvLimitNote(root.osvParsed) : "",
                  root.binauditEnabled ? SentryModel.programNote(root.binParsed) : ""].filter(function(s) { return s !== "" }).join("\n")
                visible: note !== ""
                width: osvList.width
                height: visible ? implicitHeight + Style.space(8) : 0
                topPadding: Style.space(6)
                wrapMode: Text.Wrap
                text: note
                color: root.dim
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.osvEnabled
              text: "OSV feed is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.osvEnabled && root.osvParsed !== null && !SentryModel.sourceOk(root.osvParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "OSV feed unavailable: " + SentryModel.sourceError(root.osvParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.osvEnabled && (root.osvParsed === null || SentryModel.sourceOk(root.osvParsed))
                && osvList.count === 0 && root.initialized
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: !root.initialized
                ? "Loading…"
                : root.osvParsed && root.osvParsed.failed > 0
                  ? root.osvParsed.failed + " of " + root.osvParsed.scanned + " packages could not be checked"
                  : root.noMatchText("No vulnerabilities found in your global pip/npm/cargo/go packages or Go/Rust programs")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }
          }

          // --- Containers tab (Trivy image scan) ------------------------------
          Rectangle {
            id: trivyView
            width: parent.width
            visible: root.activeTab === 6
            height: root.activeTab === 6 ? root.listHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: trivyList
              anchors.fill: parent
              clip: true
              model: root.trivyRows
              spacing: Style.space(3)
              cacheBuffer: Style.space(60)

              delegate: OsvRowDelegate {
                width: trivyList.width
                onSelected: root.openCveDetail(modelData)
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: !root.trivyEnabled
              text: "Container scanning is disabled in settings"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.trivyEnabled && root.trivyParsed !== null && !SentryModel.sourceOk(root.trivyParsed)
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: "Trivy scan unavailable: " + SentryModel.sourceError(root.trivyParsed)
              color: root.urgent
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.trivyEnabled && root.trivyParsed !== null && SentryModel.sourceOk(root.trivyParsed)
                && root.trivyParsed.available === false && trivyList.count === 0
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: root.noMatchText("Trivy isn't installed. To scan your container images, run: omarchy pkg add trivy")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.trivyEnabled && root.trivyParsed !== null && SentryModel.sourceOk(root.trivyParsed)
                && root.trivyParsed.available === true && root.trivyParsed.scanned === 0 && trivyList.count === 0
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: root.noMatchText("No local container images found to scan")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.trivyEnabled && root.trivyParsed !== null && SentryModel.sourceOk(root.trivyParsed)
                && root.trivyParsed.available === true && root.trivyParsed.scanned > 0
                && trivyList.count === 0 && root.initialized
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              text: !root.initialized
                ? "Loading…"
                : root.trivyParsed && root.trivyParsed.failed > 0
                  ? root.trivyParsed.failed + " of " + root.trivyParsed.total + " images were not checked; no High/Critical problems in the rest"
                  : root.noMatchText("No High/Critical vulnerabilities found in " + (root.trivyParsed ? root.trivyParsed.scanned : 0) + " scanned image" + (root.trivyParsed && root.trivyParsed.scanned === 1 ? "" : "s"))
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }
          }

          // --- Host tab (posture-fetch: local setup checks) -------------------
          Rectangle {
            id: hostView
            readonly property real panelHeight: root.listHeight
            width: parent.width
            visible: root.activeTab === 7
            height: root.activeTab === 7 ? panelHeight : 0
            radius: Style.space(6)
            color: "transparent"

            ListView {
              id: hostList
              anchors.fill: parent
              clip: true
              model: root.hostRows
              spacing: Style.space(3)
              delegate: PostureRowDelegate {
                width: hostList.width
                onSelected: root.openHostDetail(modelData)
              }
              header: Item {
                width: hostList.width
                height: sbomRow.implicitHeight + Style.space(6)
                Row {
                  id: sbomRow
                  width: parent.width
                  spacing: Style.space(8)
                  Button {
                    id: sbomButton
                    text: "Export package list"
                    tooltipText: "Save every installed package as a CycloneDX file (a software bill of materials) in your home folder"
                    bordered: true
                    foreground: root.foreground
                    fontFamily: root.fontFamily
                    fontSize: Style.font.caption
                    onClicked: root.exportSbom()
                  }
                  Text {
                    textFormat: Text.PlainText
                    anchors.verticalCenter: parent.verticalCenter
                    width: parent.width - sbomButton.implicitWidth - Style.space(8)
                    elide: Text.ElideMiddle
                    text: root.sbomStatus
                    color: root.dim
                    font.family: root.fontFamily
                    font.pixelSize: Style.font.caption
                  }
                }
              }
            }

            Text {
              textFormat: Text.PlainText
              anchors.centerIn: parent
              visible: root.hostRows.length === 0
              width: parent.width - Style.space(24)
              horizontalAlignment: Text.AlignHCenter
              wrapMode: Text.Wrap
              text: !root.postureCheckEnabled ? "Host checks are turned off in settings"
                : root.postureParsed === null ? "Loading…"
                : !SentryModel.sourceOk(root.postureParsed) ? "Host checks failed: " + (root.postureParsed.error || "unknown error")
                : "No host checks ran"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
            }
          }

          PanelSeparator {
            foreground: root.foreground
          }

          Row {
            width: parent.width
            spacing: Style.space(6)

            Button {
              text: root.refreshGlyph
              tooltipText: "Refresh now (R)"
              bordered: true
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              onClicked: root.refresh()
            }

            Text {
              textFormat: Text.PlainText
              anchors.verticalCenter: parent.verticalCenter
              text: root.paused ? "Sentry paused" : ("Refresh every " + Math.round(root.refreshIntervalMs / 60000) + " min · "
                + "threshold " + root.severityThreshold + " · " + "cooldown "
                + Math.round(root.notifyCooldownMs / 60000) + " min")
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }
          }

          Row {
            width: parent.width
            spacing: Style.space(6)
            visible: root.dismissedCount > 0

            Text {
              textFormat: Text.PlainText
              anchors.verticalCenter: parent.verticalCenter
              text: root.dismissedCount + " dismissed"
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }

            Button {
              text: "Clear"
              tooltipText: "Un-dismiss everything"
              bordered: true
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              onClicked: root.clearDismissed()
            }
          }
        }
      }

      // --- cve.org detail overlay ---------------------------------------------
      Rectangle {
        id: cveOverlay
        anchors.fill: parent
        visible: root.cveDetailOpen
        radius: Style.space(8)
        color: Commons.Color.popups.background

        Column {
          anchors.fill: parent
          anchors.margins: Style.space(12)
          spacing: Style.space(8)

          Row {
            width: parent.width
            spacing: Style.space(6)

            Text {
              textFormat: Text.PlainText
              width: parent.width - reportButton.implicitWidth - closeButton.implicitWidth - Style.space(12)
              anchors.verticalCenter: parent.verticalCenter
              text: root.cveDetailTitle
              elide: Text.ElideRight
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.title
              font.bold: true
            }

            Button {
              id: reportButton
              text: "Copy report"
              tooltipText: "Copy a plain-text summary (title, severity, description, references) to the clipboard"
              bordered: true
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              onClicked: root.copyToClipboard(root.buildCveReport())
            }

            Button {
              id: closeButton
              text: root.closeGlyph
              tooltipText: "Close (Q)"
              bordered: true
              foreground: root.foreground
              fontFamily: root.fontFamily
              fontSize: Style.font.caption
              onClicked: root.cveDetailOpen = false
            }
          }

          Column {
            id: fixSection
            visible: root.cveDetailFix !== null
            width: parent.width
            spacing: Style.space(4)

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.Wrap
              text: fixSection.visible
                ? "Fix available: " + root.cveDetailFix.packages + " — updated in " + root.cveDetailFix.version
                : ""
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              font.bold: true
            }

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.Wrap
              text: "Arch doesn't support upgrading a single package in isolation — this runs a full system update."
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }

            Row {
              width: parent.width
              spacing: Style.space(6)

              Text {
                textFormat: Text.PlainText
                anchors.verticalCenter: parent.verticalCenter
                text: fixSection.visible ? root.cveDetailFix.command : ""
                color: root.foreground
                font.family: root.fontFamily
                font.pixelSize: Style.font.caption
                font.bold: true
              }

              Button {
                text: "Copy"
                tooltipText: "Copy command to clipboard"
                bordered: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.copyToClipboard(root.cveDetailFix.command)
              }

              Button {
                visible: root.bar !== null
                text: "Run in terminal"
                tooltipText: "Open a floating terminal to run it"
                bordered: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.bar.run("omarchy-launch-floating-terminal-with-presentation "
                  + Util.shellQuote(root.cveDetailFix.command))
              }
            }
          }

          // Host-tab details: a command worth running for this finding. Only
          // offered: it runs when you press Run (in a terminal you can see).
          Column {
            id: hostCommandSection
            visible: root.hostDetailCommand !== ""
            width: parent.width
            spacing: Style.space(4)

            Text {
              textFormat: Text.PlainText
              width: parent.width
              wrapMode: Text.WrapAnywhere
              text: root.hostDetailCommand
              color: root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
              font.bold: true
            }

            Row {
              spacing: Style.space(6)

              Button {
                text: "Copy"
                tooltipText: "Copy command to clipboard"
                bordered: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.copyToClipboard(root.hostDetailCommand)
              }

              Button {
                visible: root.bar !== null
                text: "Run in terminal"
                tooltipText: "Open a floating terminal to run it"
                bordered: true
                foreground: root.foreground
                fontFamily: root.fontFamily
                fontSize: Style.font.caption
                onClicked: root.bar.run("omarchy-launch-floating-terminal-with-presentation "
                  + Util.shellQuote(root.hostDetailCommand))
              }
            }
          }

          Flickable {
            width: parent.width
            height: parent.height - closeButton.implicitHeight - Style.space(8)
              - (fixSection.visible ? fixSection.implicitHeight + Style.space(8) : 0)
              - (hostCommandSection.visible ? hostCommandSection.implicitHeight + Style.space(8) : 0)
            contentWidth: width
            contentHeight: detailText.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Text {
              textFormat: Text.PlainText
              id: detailText
              width: parent.width
              text: root.cveDetailText
              color: root.cveDetailError ? root.urgent : root.foreground
              font.family: root.fontFamily
              font.pixelSize: Style.font.body
              wrapMode: Text.Wrap
            }
          }
        }
      }
    }
  }

  // --- inline components ----------------------------------------------------

  component StatusPill: Rectangle {
    property string pillLabel: ""
    property string pillState: "idle"

    implicitWidth: pillText.implicitWidth + Style.space(10)
    implicitHeight: pillText.implicitHeight + Style.space(4)
    radius: Style.cornerRadius
    color: "transparent"
    border.width: 1
    border.color: pillState === "ok"
      ? Qt.rgba(0.3, 0.85, 0.4, 0.6)
      : (pillState === "error"
        ? Qt.rgba(1, 0.35, 0.35, 0.6)
        : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.3))

    Text {
      textFormat: Text.PlainText
      id: pillText
      anchors.centerIn: parent
      text: parent.pillLabel + " · " + parent.pillState
      color: parent.pillState === "ok" ? "#4cc38a"
        : (parent.pillState === "error" ? root.urgent
          : (parent.pillState === "syncing" || parent.pillState === "stale" || parent.pillState === "reboot" || parent.pillState === "partial" ? "#ffb020" : root.dim))
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      font.bold: true
    }
  }

  component TabButton: Rectangle {
    property string tabLabel: ""
    property bool tabActive: false
    signal clicked()

    implicitWidth: tabBtnLabel.implicitWidth + Style.space(16)
    implicitHeight: tabBtnLabel.implicitHeight + Style.space(6)
    radius: Style.space(4)
    color: tabActive
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.14)
      : "transparent"
    border.width: 1
    border.color: tabActive
      ? root.foreground
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.25)

    MouseArea { anchors.fill: parent; onClicked: parent.clicked() }

    Text {
      textFormat: Text.PlainText
      id: tabBtnLabel
      anchors.centerIn: parent
      text: parent.tabLabel
      color: parent.tabActive ? root.foreground : root.dim
      font.family: root.fontFamily
      font.pixelSize: Style.font.caption
      font.bold: parent.tabActive
    }
  }

  component Sparkline: Canvas {
    id: sparklineCanvas
    property var points: []
    property color lineColor: root.accentColor

    onPointsChanged: requestPaint()
    onLineColorChanged: requestPaint()
    onWidthChanged: requestPaint()
    onHeightChanged: requestPaint()

    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      if (points.length < 2) return
      ctx.strokeStyle = lineColor
      ctx.lineWidth = 1.5
      ctx.beginPath()
      ctx.moveTo(points[0].x, points[0].y)
      for (var i = 1; i < points.length; i++) ctx.lineTo(points[i].x, points[i].y)
      ctx.stroke()
    }
  }

  // Pin/unpin toggle for the CVE watchlist. Shown on rows that carry a CVE
  // id; hidden entirely (via `visible`, set by the caller) where there's
  // nothing to watch.
  component WatchStar: Text {
    textFormat: Text.PlainText
    id: watchStar
    property bool watched: false
    signal toggled()

    text: watched ? "★" : "☆"
    color: watched ? root.urgent : root.dim
    font.family: root.fontFamily
    font.pixelSize: Style.font.caption

    MouseArea {
      anchors.fill: parent
      anchors.margins: -Style.space(3)
      cursorShape: Qt.PointingHandCursor
      onClicked: watchStar.toggled()
    }
  }

  // A small "dismiss" (snooze) control: mutes a CVE the user has assessed
  // as a non-issue for their setup, without touching the global severity
  // threshold. Distinct from WatchStar, which pins a row to always show.
  component DismissButton: Text {
    textFormat: Text.PlainText
    id: dismissButton
    signal toggled()

    text: "✕"
    color: root.dim
    font.family: root.fontFamily
    font.pixelSize: Style.font.caption

    PanelToolTip {
      visible: dismissArea.containsMouse
      text: "Dismiss (hide this CVE everywhere)"
      fontFamily: root.fontFamily
    }

    MouseArea {
      id: dismissArea
      anchors.fill: parent
      anchors.margins: -Style.space(3)
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: dismissButton.toggled()
    }
  }

  component EpssBadge: Rectangle {
    property string epssValue: ""
    visible: root.epssEnabled && epssValue !== ""
    implicitWidth: epssBadgeText.implicitWidth + Style.space(6)
    implicitHeight: epssBadgeText.implicitHeight + Style.space(2)
    radius: Style.space(3)
    color: SentryModel.epssColor(epssValue)
    opacity: 0.9

    Text {
      textFormat: Text.PlainText
      id: epssBadgeText
      anchors.centerIn: parent
      text: SentryModel.epssLabel(epssValue)
      color: "white"
      font.family: root.fontFamily
      font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.72))
      font.bold: true
    }
  }

  // Strongest exploitation evidence for the row (see exploitEvidence):
  // EXPLOITED / METASPLOIT / EXPLOIT in red, SCANNABLE in orange.
  component ExploitTag: Rectangle {
    property var row: null
    readonly property var evidence: SentryModel.exploitEvidence(row)
    visible: evidence.level > 0
    implicitWidth: visible ? exploitTagText.implicitWidth + Style.space(6) : 0
    implicitHeight: exploitTagText.implicitHeight + Style.space(2)
    radius: Style.space(3)
    color: evidence.level >= 2 ? "#e5484d" : "#f76b15"

    Text {
      textFormat: Text.PlainText
      id: exploitTagText
      anchors.centerIn: parent
      text: parent.evidence.label
      color: "white"
      font.family: root.fontFamily
      font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.72))
      font.bold: true
    }
  }

  // Only visible for the worst rows (tier HIGH/CRITICAL) — a quiet signal
  // that this one combines multiple danger signs, not a badge on every row.
  component RiskBadge: Rectangle {
    id: riskBadge
    property var row: null
    readonly property var risk: SentryModel.riskScore(row)

    visible: risk.tier === "HIGH" || risk.tier === "CRITICAL"
    implicitWidth: visible ? riskBadgeText.implicitWidth + Style.space(6) : 0
    implicitHeight: visible ? riskBadgeText.implicitHeight + Style.space(2) : 0
    radius: Style.space(3)
    color: root.riskColor(risk.tier)

    Text {
      textFormat: Text.PlainText
      id: riskBadgeText
      anchors.centerIn: parent
      text: riskBadge.risk.tier + " RISK"
      color: "white"
      font.family: root.fontFamily
      font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.72))
      font.bold: true
    }

    PanelToolTip {
      visible: riskArea.containsMouse
      text: riskBadge.risk.reasons.join(" · ")
      fontFamily: root.fontFamily
    }

    MouseArea {
      id: riskArea
      anchors.fill: parent
      hoverEnabled: true
    }
  }

  component InstalledTag: Rectangle {
    property bool isInstalled: false
    visible: isInstalled
    implicitWidth: installedTagText.implicitWidth + Style.space(6)
    implicitHeight: installedTagText.implicitHeight + Style.space(2)
    radius: Style.space(3)
    color: "#f76b15"

    Text {
      textFormat: Text.PlainText
      id: installedTagText
      anchors.centerIn: parent
      text: "INSTALLED"
      color: "white"
      font.family: root.fontFamily
      font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.72))
      font.bold: true
    }
  }

  component ArchRowDelegate: Rectangle {
    required property var modelData
    signal selected()

    implicitHeight: Style.space(62)
    radius: Style.space(5)
    color: archRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: root.severityColor(parent.modelData.severity)
    }

    MouseArea {
      id: archRowArea
      anchors.fill: parent
      hoverEnabled: true
      onClicked: function() { parent.selected() }
    }

    Column {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(1)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          width: parent.width - archSevLabel.implicitWidth - archRiskBadge.implicitWidth - archEdbTag.implicitWidth - archEpssBadge.implicitWidth - archWatchStar.implicitWidth - archDismissButton.implicitWidth - Style.space(28)
          elide: Text.ElideRight
          text: modelData.id
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          id: archSevLabel
          anchors.verticalCenter: parent.verticalCenter
          text: modelData.severity
          color: root.severityColor(modelData.severity)
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        RiskBadge {
          id: archRiskBadge
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        EpssBadge {
          id: archEpssBadge
          anchors.verticalCenter: parent.verticalCenter
          epssValue: modelData.epss || ""
        }

        ExploitTag {
          id: archEdbTag
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        WatchStar {
          id: archWatchStar
          anchors.verticalCenter: parent.verticalCenter
          watched: SentryModel.isWatched(modelData, root.watchlist)
          onToggled: root.toggleWatch(SentryModel.firstCve(modelData))
        }

        DismissButton {
          id: archDismissButton
          anchors.verticalCenter: parent.verticalCenter
          onToggled: root.toggleDismiss(SentryModel.firstCve(modelData))
        }
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.packages
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: {
          var parts = []
          if (modelData.unconfirmed) parts.push("unconfirmed: yours is newer than " + modelData.lastAffected + ", no fix recorded")
          else if (modelData.unfixed) parts.push("no fix released")
          else if (modelData.fixed) parts.push("fix " + modelData.fixed)
          if (modelData.typeName) parts.push(modelData.typeName)
          if (modelData.date) parts.push(SentryModel.shortDate(modelData.date))
          return parts.join(" · ")
        }
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component KevRowDelegate: Rectangle {
    required property var modelData
    signal selected()

    implicitHeight: Style.space(62)
    radius: Style.space(5)
    color: kevRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: parent.modelData.ransomware ? root.urgent : (parent.modelData.installed ? "#f76b15" : "#e87a45")
    }

    MouseArea {
      id: kevRowArea
      anchors.fill: parent
      hoverEnabled: true
      onClicked: function() { parent.selected() }
    }

    Column {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(1)

      Row {
        width: parent.width
        spacing: Style.space(6)

        Text {
          textFormat: Text.PlainText
          width: parent.width - kevRansomLabel.implicitWidth - kevRiskBadge.implicitWidth - kevInstalledTag.implicitWidth - kevEpssBadge.implicitWidth - kevEdbTag.implicitWidth - kevWatchStar.implicitWidth - kevDismissButton.implicitWidth - Style.space(24)
          elide: Text.ElideRight
          text: modelData.id
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          id: kevRansomLabel
          anchors.verticalCenter: parent.verticalCenter
          visible: modelData.ransomware
          text: "RANSOM"
          color: root.urgent
          font.family: root.fontFamily
          font.pixelSize: Math.max(7, Math.round(Style.font.caption * 0.78))
          font.bold: true
        }

        RiskBadge {
          id: kevRiskBadge
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        InstalledTag {
          id: kevInstalledTag
          anchors.verticalCenter: parent.verticalCenter
          isInstalled: modelData.installed
        }

        EpssBadge {
          id: kevEpssBadge
          anchors.verticalCenter: parent.verticalCenter
          epssValue: modelData.epss || ""
        }

        ExploitTag {
          id: kevEdbTag
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        WatchStar {
          id: kevWatchStar
          anchors.verticalCenter: parent.verticalCenter
          watched: SentryModel.isWatched(modelData, root.watchlist)
          onToggled: root.toggleWatch(SentryModel.firstCve(modelData))
        }

        DismissButton {
          id: kevDismissButton
          anchors.verticalCenter: parent.verticalCenter
          onToggled: root.toggleDismiss(SentryModel.firstCve(modelData))
        }
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: {
          var parts = []
          if (modelData.vendor) parts.push(modelData.vendor)
          if (modelData.product) parts.push(modelData.product)
          return parts.join(" ") + (modelData.name ? " — " + modelData.name : "")
        }
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: {
          var parts = []
          if (modelData.date) parts.push("added " + SentryModel.shortDate(modelData.date))
          if (modelData.due) parts.push("due " + SentryModel.shortDate(modelData.due))
          return parts.join(" · ")
        }
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component NvdRowDelegate: Rectangle {
    required property var modelData
    signal selected()

    implicitHeight: Style.space(62)
    radius: Style.space(5)
    color: nvdRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: root.severityColor(parent.modelData.severity)
    }

    MouseArea {
      id: nvdRowArea
      anchors.fill: parent
      hoverEnabled: true
      onClicked: function() { parent.selected() }
    }

    Column {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(1)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          width: parent.width - nvdSevLabel.implicitWidth - nvdRiskBadge.implicitWidth - nvdScoreLabel.implicitWidth - nvdEpssBadge.implicitWidth - nvdEdbTag.implicitWidth - nvdWatchStar.implicitWidth - nvdDismissButton.implicitWidth - Style.space(28)
          elide: Text.ElideRight
          text: modelData.id
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          id: nvdSevLabel
          anchors.verticalCenter: parent.verticalCenter
          text: modelData.severity
          color: root.severityColor(modelData.severity)
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        RiskBadge {
          id: nvdRiskBadge
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        Text {
          textFormat: Text.PlainText
          id: nvdScoreLabel
          anchors.verticalCenter: parent.verticalCenter
          visible: modelData.score !== null
          text: modelData.score !== null ? String(modelData.score) : ""
          color: root.dim
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
        }

        EpssBadge {
          id: nvdEpssBadge
          anchors.verticalCenter: parent.verticalCenter
          epssValue: modelData.epss || ""
        }

        ExploitTag {
          id: nvdEdbTag
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        WatchStar {
          id: nvdWatchStar
          anchors.verticalCenter: parent.verticalCenter
          watched: SentryModel.isWatched(modelData, root.watchlist)
          onToggled: root.toggleWatch(SentryModel.firstCve(modelData))
        }

        DismissButton {
          id: nvdDismissButton
          anchors.verticalCenter: parent.verticalCenter
          onToggled: root.toggleDismiss(SentryModel.firstCve(modelData))
        }
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: (modelData.description || "").slice(0, 100)
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.date ? SentryModel.shortDate(modelData.date) : ""
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component OsvRowDelegate: Rectangle {
    required property var modelData
    signal selected()

    implicitHeight: Style.space(62)
    radius: Style.space(5)
    color: osvRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: root.severityColor(parent.modelData.severity)
    }

    MouseArea {
      id: osvRowArea
      anchors.fill: parent
      hoverEnabled: true
      onClicked: function() { parent.selected() }
    }

    Column {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(1)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          width: parent.width - osvSevLabel.implicitWidth - osvRiskBadge.implicitWidth - osvEpssBadge.implicitWidth - osvEdbTag.implicitWidth - osvWatchStar.implicitWidth - osvDismissButton.implicitWidth - Style.space(24)
          elide: Text.ElideRight
          text: modelData.ecosystem + " · " + modelData.packages + " " + modelData.version
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          id: osvSevLabel
          anchors.verticalCenter: parent.verticalCenter
          text: modelData.malicious ? "MALICIOUS" : modelData.severity
          color: modelData.malicious ? root.urgent : root.severityColor(modelData.severity)
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        RiskBadge {
          id: osvRiskBadge
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        EpssBadge {
          id: osvEpssBadge
          anchors.verticalCenter: parent.verticalCenter
          epssValue: modelData.epss || ""
        }

        ExploitTag {
          id: osvEdbTag
          anchors.verticalCenter: parent.verticalCenter
          row: modelData
        }

        WatchStar {
          id: osvWatchStar
          anchors.verticalCenter: parent.verticalCenter
          watched: SentryModel.isWatched(modelData, root.watchlist)
          onToggled: root.toggleWatch(SentryModel.firstCve(modelData))
        }

        DismissButton {
          id: osvDismissButton
          anchors.verticalCenter: parent.verticalCenter
          onToggled: root.toggleDismiss(SentryModel.firstCve(modelData))
        }
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.id + (modelData.description ? " — " + modelData.description : "")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component AlertRowDelegate: Rectangle {
    required property var modelData
    signal selected()

    implicitHeight: Style.space(62)
    radius: Style.space(5)
    color: alertRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: "#0091ff"
    }

    MouseArea {
      id: alertRowArea
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: {
        // modelData.link comes from the NCSC-NL feed over the network — only
        // ever hand a plain http(s) URL to the OS's external handler, never
        // whatever scheme a compromised/hijacked feed might substitute.
        if (/^https?:\/\//.test(String(modelData.link || ""))) {
          Qt.openUrlExternally(modelData.link)
        }
      }
    }

    Column {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(1)

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.title || modelData.id
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.link ? modelData.link.replace(/^https?:\/\//, "").slice(0, 60) : ""
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        elide: Text.ElideRight
        text: modelData.date ? SentryModel.timeAgo(modelData.date, Date.now()) : ""
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component PostureRowDelegate: Rectangle {
    required property var modelData
    signal selected()
    readonly property color statusColor: modelData.status === "bad" ? root.urgent
      : modelData.status === "warn" ? root.severityColor("HIGH")
      : modelData.status === "ok" ? root.dim : root.foreground
    readonly property bool canAccept: modelData.id === "persistence" && modelData.status === "warn"

    implicitHeight: postureCol.implicitHeight + Style.space(16)
    radius: Style.space(5)
    color: postureRowArea.containsMouse
      ? Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.1)
      : Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    // Declared before the content so the Accept button stays clickable on top.
    MouseArea {
      id: postureRowArea
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onClicked: parent.selected()
    }

    Rectangle {
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.left: parent.left
      anchors.margins: Style.space(4)
      width: 4
      radius: 2
      color: parent.statusColor
    }

    Column {
      id: postureCol
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(14)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(2)

      Row {
        width: parent.width
        spacing: Style.space(8)

        Text {
          textFormat: Text.PlainText
          width: parent.width - postureStatus.implicitWidth - (acceptButton.visible ? acceptButton.implicitWidth + Style.space(8) : 0) - Style.space(8)
          elide: Text.ElideRight
          text: modelData.label
          color: root.foreground
          font.family: root.fontFamily
          font.pixelSize: Style.font.body
          font.bold: true
        }

        Text {
          textFormat: Text.PlainText
          id: postureStatus
          anchors.verticalCenter: parent.verticalCenter
          text: String(modelData.status || "").toUpperCase()
          color: parent.parent.parent.statusColor
          font.family: root.fontFamily
          font.pixelSize: Style.font.caption
          font.bold: true
        }

        Button {
          id: acceptButton
          visible: parent.parent.parent.canAccept
          anchors.verticalCenter: parent.verticalCenter
          text: "Accept"
          tooltipText: "These entries are yours: stop flagging them"
          bordered: true
          foreground: root.foreground
          fontFamily: root.fontFamily
          fontSize: Style.font.caption
          onClicked: root.acceptPersistence()
        }
      }

      Text {
        textFormat: Text.PlainText
        width: parent.width
        wrapMode: Text.Wrap
        text: modelData.detail + (Array.isArray(modelData.entries) && modelData.entries.length > 0
          ? "\n" + modelData.entries.slice(0, 12).join("\n") + (modelData.entries.length > 12 ? "\n+" + (modelData.entries.length - 12) + " more" : "")
          : "")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }

  component ForeignRowDelegate: Rectangle {
    required property var modelData

    implicitHeight: Style.space(40)
    radius: Style.space(5)
    color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.04)

    Row {
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(10)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(8)

      Text {
        textFormat: Text.PlainText
        width: parent.width - aurSourceLabel.implicitWidth - aurVersionLabel.implicitWidth - Style.space(16)
        elide: Text.ElideRight
        text: modelData.name
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        font.bold: true
      }

      Text {
        textFormat: Text.PlainText
        id: aurSourceLabel
        anchors.verticalCenter: parent.verticalCenter
        text: modelData.source || ""
        color: modelData.source === "Flatpak" ? root.accentColor : root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        font.bold: true
      }

      Text {
        textFormat: Text.PlainText
        id: aurVersionLabel
        anchors.verticalCenter: parent.verticalCenter
        text: modelData.version
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
      }
    }
  }
}
