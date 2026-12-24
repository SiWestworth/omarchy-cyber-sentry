// SentryModel.js — pure-data layer for cyber.sentry.
//
// Takes the JSON emitted by the bash fetchers and turns it into rows the
// panel can render, plus the filtering/sorting/format helpers the panel
// needs. No QML or Quickshell imports: keep it testable.
//
// Sources: arch-fetch, kev-fetch, epss-fetch, exploitdb-fetch, nvd-fetch,
//          alerts-fetch, osv-fetch

.pragma library

var SEVERITIES = ["Critical", "High", "Medium", "Low", "Unknown"]

function clamp(value, min, max, fallback) {
  var v = parseFloat(value)
  if (isNaN(v)) return fallback
  return Math.min(max, Math.max(min, v))
}

function severityRank(sev) {
  var s = String(sev || "").toLowerCase()
  if (s.indexOf("critical") >= 0) return 3
  if (s.indexOf("high") >= 0) return 2
  if (s.indexOf("medium") >= 0) return 1
  if (s.indexOf("low") >= 0) return 0
  return -1
}

function severityKey(sev) {
  var r = severityRank(sev)
  if (r >= 3) return "critical"
  if (r === 2) return "high"
  if (r === 1) return "medium"
  if (r === 0) return "low"
  return "unknown"
}

function meetsThreshold(sev, threshold) {
  var t = severityRank(threshold)
  return t < 0 || severityRank(sev) >= t
}

// Single point of truth for "does this row pass the severity threshold" so
// the badge count, the visible lists, and notifications can never disagree.
function filterByThreshold(rows, threshold) {
  return rows.filter(function(r) { return meetsThreshold(r.severity, threshold) })
}

function affectedCount(archParsed, threshold) {
  var list = objectList(archParsed, "advisories")
  return filterByThreshold(list, threshold).length
}

// True if this row's primary CVE is in the user's watchlist. Rows with no
// CVE (alerts) are never watchable.
function isWatched(row, watchlist) {
  if (!watchlist || watchlist.length === 0) return false
  var cve = firstCve(row)
  return !!cve && watchlist.indexOf(cve) >= 0
}

// Like filterByThreshold, but a watchlisted row is always kept regardless of
// severity — pinning a CVE means "always show me this," not "show me this
// if it's also otherwise severe enough." Only used for the visible System/
// Recent lists; the badge count and notifications intentionally keep using
// plain filterByThreshold since those are about "what needs attention now."
function filterByThresholdOrWatched(rows, threshold, watchlist) {
  return rows.filter(function(r) {
    return meetsThreshold(r.severity, threshold) || isWatched(r, watchlist)
  })
}

// True if this row's primary CVE has been dismissed ("I've assessed this
// and don't need to see it again"). Unlike the watchlist, dismissal isn't
// threshold-scoped — a dismissed row is hidden from every tab it could
// appear in, not just System/Recent/Dev.
function isDismissed(row, dismissedList) {
  if (!dismissedList || dismissedList.length === 0) return false
  var cve = firstCve(row)
  return !!cve && dismissedList.indexOf(cve) >= 0
}

// Drops dismissed rows entirely, independent of severity threshold or
// watchlist status — dismissing is a stronger, more specific signal than
// "always show me this," so it takes precedence if a CVE is somehow both.
function filterOutDismissed(rows, dismissedList) {
  if (!dismissedList || dismissedList.length === 0) return rows
  return rows.filter(function(r) { return !isDismissed(r, dismissedList) })
}

// Free-text filter shared by every tab, including the plain {name, version}
// objects the AUR tab uses (not a "row" at all). Deliberately defensive
// about field presence rather than switching on row.type, since each
// source's row shape carries a different subset of these fields (a KEV row
// has vendor/product/name, an arch row has packages, an OSV row has
// ecosystem, etc.) — checking whichever exist is simpler and safer than
// keeping a type-to-fields map in sync as new sources get added.
var SEARCH_FIELDS = ["id", "packages", "description", "vendor", "product", "name", "title", "ecosystem", "version"]

function matchesSearch(row, query) {
  var q = String(query || "").trim().toLowerCase()
  if (!q || !row) return true
  for (var i = 0; i < SEARCH_FIELDS.length; i++) {
    var v = row[SEARCH_FIELDS[i]]
    if (v && String(v).toLowerCase().indexOf(q) >= 0) return true
  }
  return false
}

function filterBySearch(rows, query) {
  var q = String(query || "").trim()
  if (!q) return rows
  return rows.filter(function(r) { return matchesSearch(r, q) })
}

// --- Row builders ----------------------------------------------------------

function archRow(a) {
  return {
    type: "arch",
    id: String(a.name || ""),
    severity: String(a.severity || ""),
    packages: String(a.packages || ""),
    fixed: String(a.fixed || ""),
    unfixed: a.unfixed === true,
    unconfirmed: a.unconfirmed === true,
    lastAffected: String(a.lastAffected || ""),
    cves: Array.isArray(a.cves) ? a.cves : [],
    date: String(a.date || ""),
    reference: String(a.reference || ""),
    typeName: String(a.type || "")
  }
}

function kevRow(k) {
  return {
    type: "kev",
    id: String(k.cveID || ""),
    severity: "",
    packages: "",
    fixed: "",
    unfixed: false,
    cves: [String(k.cveID || "")],
    date: String(k.dateAdded || ""),
    reference: "",
    vendor: String(k.vendorProject || ""),
    product: String(k.product || ""),
    name: String(k.vulnerabilityName || ""),
    description: String(k.shortDescription || ""),
    action: String(k.requiredAction || ""),
    due: String(k.dueDate || ""),
    ransomware: String(k.knownRansomwareCampaignUse || "").toLowerCase() === "known",
    installed: false
  }
}

function nvdRow(a) {
  return {
    type: "nvd",
    id: String(a.id || ""),
    severity: String(a.severity || ""),
    packages: "",
    fixed: "",
    unfixed: false,
    cves: [String(a.id || "")],
    date: String(a.published || ""),
    reference: "",
    description: String(a.description || ""),
    score: a.score !== undefined ? a.score : null,
    vector: String(a.vector || ""),
    references: Array.isArray(a.references) ? a.references : []
  }
}

// GHSA advisory. Field-shape-compatible with nvdRow() on purpose so both
// can share the same row delegate in the Recent tab. The ecosystem/package
// (and a "+N more" suffix when an advisory affects several packages) is
// folded into the description text rather than a new UI field, to avoid
// touching the shared delegate for a merged-in source.
function ghsaRow(g) {
  var pkgTag = g.package
    ? "[" + (g.ecosystem || "?") + " · " + g.package + (g.packageCount > 1 ? " +" + (g.packageCount - 1) + " more" : "") + "] "
    : ""
  return {
    type: "ghsa",
    id: String(g.id || g.cve_id || ""),
    severity: String(g.severity || "").toUpperCase(),
    packages: String(g.package || ""),
    fixed: "",
    unfixed: false,
    cves: g.cve_id ? [String(g.cve_id)] : [],
    date: String(g.published || ""),
    reference: "",
    description: pkgTag + String(g.summary || ""),
    score: (g.score !== undefined && g.score !== null) ? g.score : null,
    vector: "",
    references: g.references || []
  }
}

// Combine NVD and GHSA recent-advisory rows into one feed, dropping a GHSA
// entry whose CVE already has an NVD row — NVD is the "official" record for
// a CVE that both sources happen to cover, so it's kept and the GHSA
// duplicate is dropped rather than showing the same CVE twice. GHSA entries
// with no CVE (or a CVE NVD hasn't picked up) always pass through — that's
// exactly the coverage GHSA adds that NVD alone doesn't have.
function mergeNvdAndGhsa(nvdRowsList, ghsaRowsList) {
  var nvdCves = {}
  for (var i = 0; i < nvdRowsList.length; i++) {
    var cve = firstCve(nvdRowsList[i])
    if (cve) nvdCves[cve] = true
  }
  var extraGhsa = ghsaRowsList.filter(function(r) {
    var cve = firstCve(r)
    return !cve || !nvdCves[cve]
  })
  return nvdRowsList.concat(extraGhsa)
}

// OSV.dev finding for a globally-installed pip/npm/cargo/go package. Unlike
// the KEV/NVD rows, the description/severity/references are already fully
// populated by osv-fetch itself (no on-demand cve.org lookup needed) since
// OSV's /v1/query returns full vulnerability details in one round trip.
function osvRow(o) {
  return {
    type: "osv",
    id: String(o.id || ""),
    severity: String(o.severity || ""),
    packages: String(o.package || ""),
    fixed: "",
    unfixed: false,
    cves: Array.isArray(o.aliases) ? o.aliases.filter(function(c) { return typeof c === "string" }) : [],
    date: "",
    reference: "",
    ecosystem: String(o.ecosystem || ""),
    version: String(o.version || ""),
    description: String(o.summary || ""),
    references: o.references || [],
    // A known-malicious package (OSV MAL- id or CWE-506), not just a buggy one.
    malicious: o.malicious === true || /^MAL-/.test(String(o.id || ""))
  }
}

// binaudit-fetch finding: one Go/Rust program (or a set of programs from one
// release) with known-vulnerable code built in. Shaped like osvRow() so it
// lists in the Dev tab with the same delegate.
function binaryRow(b) {
  var libs = Array.isArray(b.libraries) ? b.libraries : []
  var n = Number(b.vulnCount) || 0
  var fixes = libs.slice(0, 4).map(function(l) {
    return String(l.name) + " " + String(l.version) + (l.fixed ? " → " + String(l.fixed) : "")
  })
  return {
    type: "osv",
    binary: true,
    id: n + (n === 1 ? " known vulnerability" : " known vulnerabilities"),
    severity: String(b.severity || "UNKNOWN"),
    packages: String(b.program || ""),
    fixed: "",
    unfixed: false,
    cves: Array.isArray(b.cves) ? b.cves.filter(function(c) { return typeof c === "string" }) : [],
    date: "",
    reference: "",
    ecosystem: String(b.language || "") + " program",
    version: "",
    paths: Array.isArray(b.paths) ? b.paths.map(String) : [],
    description: "built in with " + String(b.toolchain || b.language || "")
      + ". Update or rebuild it: " + fixes.join(", ") + (libs.length > 4 ? ", +" + (libs.length - 4) + " more" : "")
      + (b.summary ? ". Worst: " + String(b.summary) : ""),
    references: (Array.isArray(b.ids) ? b.ids : []).slice(0, 5).map(function(id) { return "https://osv.dev/vulnerability/" + id }),
    malicious: b.malicious === true
  }
}

// binaudit-fetch findings that have not been announced yet, at or above the
// severity threshold. Keys are "bin:<program>:<advisory id>".
function newProgramFindings(parsed, notified, threshold) {
  // present: every qualifying key still in the result, announced or not, so the
  // caller can keep them from being pruned (and re-announced) after 7 days.
  var out = { keys: [], programs: [], urgent: false, present: [] }
  objectList(parsed, "findings").forEach(function(f) {
    if (!meetsThreshold(f.severity, threshold) && f.malicious !== true) return
    var program = String(f.program || "")
    var ids = Array.isArray(f.ids) ? f.ids : []
    var all = ids.map(function(id) { return "bin:" + program + ":" + String(id) })
    out.present = out.present.concat(all)
    var keys = all.filter(function(k) { return !notified || notified[k] === undefined })
    if (keys.length === 0) return
    out.keys = out.keys.concat(keys)
    out.programs.push(program)
    if (f.malicious === true || severityRank(f.severity) >= 3) out.urgent = true
  })
  return out
}

// A note for under the Dev tab list about programs that were not fully
// checked: old Go programs whose library list can't be read, and private Go
// modules that were not sent to OSV.dev. "" when there is nothing to say.
function programNote(binParsed) {
  if (!sourceOk(binParsed)) return ""
  var parts = []
  var unchecked = Array.isArray(binParsed.unchecked) ? binParsed.unchecked : []
  if (unchecked.length > 0) {
    var names = unchecked.map(function(p) { return String(p).split("/").pop() })
    parts.push(unchecked.length + " Go program" + (unchecked.length === 1 ? " was" : "s were")
      + " built before Go 1.18 and can't be checked (" + names.slice(0, 5).join(", ")
      + (names.length > 5 ? ", +" + (names.length - 5) + " more" : "") + "): rebuild or update "
      + (unchecked.length === 1 ? "it" : "them") + ".")
  }
  var gone = Number(binParsed.notInProgram) || 0
  if (gone > 0) parts.push(gone + " Go advisor" + (gone === 1 ? "y was" : "ies were")
    + " left out: govulncheck found the vulnerable code isn't built into the program.")
  var skipped = Number(binParsed.skippedPrivate) || 0
  if (skipped > 0) parts.push(skipped + " private Go module" + (skipped === 1 ? " was" : "s were") + " not sent to OSV.dev.")
  var unconfirmed = Number(binParsed.skippedUnconfirmed) || 0
  if (unconfirmed > 0) parts.push(unconfirmed + " Go module" + (unconfirmed === 1 ? "" : "s")
    + " from programs not installed with go install module@version " + (unconfirmed === 1 ? "was" : "were")
    + " not sent to OSV.dev: where " + (unconfirmed === 1 ? "it" : "they") + " came from can't be confirmed (see the settings).")
  return parts.join(" ")
}

// --- Host tab detail view ----------------------------------------------------
// What a Host-tab row means and what to do about it, for the detail overlay
// opened by clicking the row. Returns {title, text, command}: command is a
// shell command worth running for this finding ("" when there is none). It
// is only ever offered to copy or open in a terminal, never run by itself.
var STATUS_WORDS = { ok: "OK", info: "Note", warn: "Warning", bad: "Problem", unknown: "Unknown" }
var HOST_GUIDE = {
  siglevel: { what: "Whether pacman only installs packages signed by a key it trusts, for every repository in /etc/pacman.conf.",
    why: "The signature is how pacman knows a package really came from its packager. Without it, a hacked mirror or anyone on your network could hand you a modified package and pacman would install it.",
    todo: "In /etc/pacman.conf, give each listed repository \"SigLevel = Required DatabaseOptional\" (or delete its SigLevel line to use the default) and remove any TrustAll.",
    command: "sudoedit /etc/pacman.conf" },
  firewall: { what: "Whether a firewall service (ufw, nftables, firewalld or iptables) is running and switched on.",
    why: "A firewall decides which incoming connections reach programs listening on this machine, so a service you didn't mean to expose can't be reached from the network.",
    todo: "Omarchy ships ufw: switch it on, then check its rules with \"sudo ufw status verbose\".",
    command: "sudo ufw enable" },
  ports: { what: "TCP services listening on an address other machines can reach (not loopback or a container/VM bridge).",
    why: "Every listening service is a way in. If it has a bug, or weak or no login, anyone who can reach it can try it.",
    todo: "Check each port is a service you meant to run. Stop the ones you don't need, or bind them to 127.0.0.1. The Reachable rows below show how well each is sandboxed.",
    command: "ss -tlnp" },
  secureboot: { what: "Whether the firmware only starts a bootloader and kernel signed with enrolled keys, and whether it was left in Setup Mode.",
    why: "With Secure Boot off, malware that gets root can replace the bootloader or kernel and keep running below everything else, surviving reinstalls of user programs. Setup Mode lets anything enrol its own keys.",
    todo: "Set it up with sbctl (Arch wiki: Unified Extensible Firmware Interface/Secure Boot), then switch Secure Boot on in the firmware settings. Check the current state with the command below.",
    command: "sbctl status" },
  encryption: { what: "Whether /, /home and swap sit on an encrypted (LUKS) device.",
    why: "Without disk encryption, anyone holding the laptop can read every file, including saved passwords, keys and browser sessions, by booting another system.",
    todo: "Encryption is easiest to add by reinstalling with encryption on. Converting in place (cryptsetup reencrypt) is possible but risky: back up everything first.",
    command: "lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS" },
  kernel: { what: "Kernel protections Arch turns on by default (symlink/hardlink/FIFO protections, ptrace scope), plus optional extras like hiding kernel addresses and lockdown.",
    why: "These settings block common ways a program running as you can attack other programs or the kernel. A protection switched off usually means something changed it on purpose.",
    todo: "Find what sets the value (grep -r in /etc/sysctl.d and /usr/lib/sysctl.d) and remove it. Optional extras go in a file such as /etc/sysctl.d/99-hardening.conf.",
    command: "sysctl fs.protected_symlinks fs.protected_hardlinks fs.protected_fifos fs.protected_regular kernel.yama.ptrace_scope kernel.kptr_restrict kernel.dmesg_restrict" },
  ssh: { what: "How the SSH server (sshd) lets people log in, when it's running: passwords, keyboard-interactive logins and root logins.",
    why: "SSH servers reachable from the internet get password-guessing attempts within minutes. Key-only logins stop that whole class of attack.",
    todo: "Put \"PasswordAuthentication no\", \"KbdInteractiveAuthentication no\" and \"PermitRootLogin no\" in a file in /etc/ssh/sshd_config.d/, check you can still log in with your key, then run: sudo systemctl reload sshd",
    command: "sudoedit /etc/ssh/sshd_config.d/10-hardening.conf" },
  ioc: { what: "Leftovers of known malware: the rat-agent service the July 2025 AUR malware installed, and a non-empty /etc/ld.so.preload (which loads a library into every program).",
    why: "Either one means something has had root on this machine.",
    todo: "Disconnect from the network. From another device, change the passwords and tokens this machine had access to. Then remove the malicious package and files, or better, reinstall. The command below shows what is there.",
    command: "systemctl list-unit-files 'rat-agent*'; cat /etc/ld.so.preload" },
  persistence: { what: "Places a program can make itself start automatically: systemd units and user services, XDG autostart, pacman hooks, /etc/profile.d and Hyprland exec lines. Files a package installed are left out.",
    why: "Malware almost always adds itself to one of these to come back after a reboot. A new entry you don't recognise is worth a look.",
    todo: "Check each entry below is something you or a program you trust added. If they're all yours, press Accept in the list and they won't be flagged again." },
  integrity: { what: "A weekly check (as root) of every installed file against the size and checksum pacman recorded when it installed the package.",
    why: "A program, library or boot file that no longer matches its package was changed after install, by you, by a careless script or by malware.",
    todo: "If you didn't change the files yourself, reinstall the packages they belong to, then look for how they were changed." },
  expose: { what: "A service other machines can reach, with systemd's sandboxing score (0 = locked down, 10 = runs with full rights).",
    why: "If a network-facing service has a bug, the sandbox decides how much an attacker gets: a well-sandboxed service can't read your files or change the system.",
    todo: "Stop it if you don't need it, or keep it behind the firewall. To sandbox it, add hardening to a drop-in (sudo systemctl edit <unit>): see what systemd suggests with the command below." },
  discovery: { what: "Programs that listen for local-network discovery: mDNS (printers, Chromecasts), LLMNR, DHCP and SSDP.",
    why: "Desktops use these on purpose to find printers, screens and the router. They are normal, but they do answer anyone on the same network.",
    todo: "Nothing to do on a trusted network. On public Wi-Fi, the firewall keeps them from being reached." },
  ext: { what: "Editor and browser extensions: Microsoft's list of malicious VS Code extensions, hidden invisible-character code (the GlassWorm technique), browser extensions loaded from outside the store, and unsigned Firefox add-ons.",
    why: "Extensions run with your editor's or browser's full access: your code, tokens, cookies and every page you visit.",
    todo: "Remove anything flagged that you didn't install on purpose, then change the passwords and tokens it could reach." },
  pkgbuild: { what: "Warning signs in the build and install scripts of AUR and other foreign packages: downloads run as code, hidden code, paste sites, bare IP addresses.",
    why: "The July 2025 AUR malware hid in exactly these scripts. AUR packages are not reviewed; the script is the package.",
    todo: "Read the flagged lines. If you can't tell what they do or why, remove the package and report it on its AUR page." },
  eol: { what: "Software whose release line no longer gets security fixes, from endoflife.date.",
    why: "Once a release line is end-of-life, new holes in it are never fixed, and often never even checked against it.",
    todo: "Move to a supported release line." }
}
function hostGuideKey(row) {
  var id = String(row && row.id || "")
  if (id === "expose:discovery") return "discovery"
  var k = id.split(":")[0]
  return HOST_GUIDE[k] ? k : ""
}
// A VS Code extension id as the marketplace allows it: publisher.name, each
// part letters, digits and hyphens, starting with a letter or digit.
var EXT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]*\.[A-Za-z0-9][A-Za-z0-9-]*$/
// The other names that go into a Host command, checked the same way so no
// value can carry shell syntax or pose as an option. None of these character
// sets needs quoting in a shell, except the backslash in systemd's escaped
// unit names (dev-disk-by\\x2duuid…), so units go in single-quoted.
var PKG_NAME_RE = /^[A-Za-z0-9@_+][A-Za-z0-9@._+-]*$/      // pacman package
var UNIT_NAME_RE = /^[A-Za-z0-9:_.@\\][A-Za-z0-9:_.@\\-]*$/ // systemd unit
var MISE_NAME_RE = /^[A-Za-z0-9@][A-Za-z0-9@:/._+-]*$/      // mise tool, e.g. node, npm:@scope/pkg
function hostCommand(row, key) {
  var g = HOST_GUIDE[key] || {}
  if (key === "integrity") {
    if (row.id === "integrity:stale") return "systemctl status cyber-sentry-integrity.timer"
    if (Array.isArray(row.packages) && row.packages.length > 0)
      return row.packages.every(function(p) { return PKG_NAME_RE.test(p) }) ? "sudo pacman -S " + row.packages.join(" ") : ""
    return row.status === "info" && /Not set up/.test(row.detail) ? INTEGRITY_SETUP : ""
  }
  if (key === "expose") return row.scored && UNIT_NAME_RE.test(row.unit) ? "systemd-analyze security '" + row.unit + "'" : "ss -tulnp"
  if (key === "pkgbuild") return PKG_NAME_RE.test(row.package) ? "pacman -Qi " + row.package : ""
  if (key === "ext") {
    if ((row.kind === "malicious" || row.kind === "hidden-code") && row.extId) {
      var cli = { "VS Code": "code", "VS Code Insiders": "code-insiders", "Code - OSS": "code-oss", "VSCodium": "codium", "Cursor": "cursor", "Windsurf": "windsurf" }[row.where]
      // The id comes from the editor's own extension metadata, which a
      // malicious extension controls: only a well-formed publisher.name id
      // becomes a command, and it goes in as one quoted, literal argument.
      return cli && EXT_ID_RE.test(row.extId) ? cli + " --uninstall-extension '" + row.extId + "'" : ""
    }
    return ""
  }
  if (key === "eol") {
    if (row.source === "mise") return !row.name ? "mise ls" : MISE_NAME_RE.test(row.name) ? "mise ls " + row.name : ""
    if (row.source === "flatpak") return "flatpak update"
    return ""
  }
  if (key === "firewall" && /No firewall service/.test(String(row.detail))) return "sudo systemctl enable --now ufw && sudo ufw enable"
  return g.command || ""
}
function hostDetail(row) {
  if (!row || typeof row !== "object") return { title: "", text: "", command: "" }
  var key = hostGuideKey(row)
  var g = HOST_GUIDE[key] || {}
  var lines = [(STATUS_WORDS[row.status] || String(row.status || "")) + ": " + String(row.detail || "")]
  var list = Array.isArray(row.entries) ? row.entries : Array.isArray(row.files) ? row.files : []
  if (list.length > 0) lines.push("", (row.entries ? "Entries:" : "Files:"), list.join("\n"))
  if (g.what) lines.push("", "What this checks", g.what)
  if (g.why) lines.push("", "Why it matters", g.why)
  // Advice is for a finding; a clean result doesn't need it.
  if (g.todo && row.status !== "ok") lines.push("", "What to do", g.todo)
  return { title: String(row.label || ""), text: lines.join("\n"),
    command: row.status === "ok" ? "" : hostCommand(row, key) }
}

// expose-fetch result as Host-tab rows: services other machines can reach,
// least sandboxed first.
var REACH_TEXT = { all: "every network", network: "your network" }
function exposeChecks(parsed) {
  if (!parsed || parsed.ok !== true || !Array.isArray(parsed.services)) return []
  var rows = [], discovery = []
  var fw = parsed.firewall === true
  parsed.services.forEach(function(s) {
    if (!s || typeof s !== "object") return
    var name = String(s.name || s.unit || "?")
    var ports = Array.isArray(s.ports) ? s.ports.join(", ") : ""
    if (s.discovery) { discovery.push(name + " (" + ports + ")"); return }
    var score = typeof s.exposure === "number" ? s.exposure : null
    var sandbox = score !== null
      ? "sandbox score " + score.toFixed(1) + " of 10" + (score >= 9 ? ", almost no sandboxing" : score >= 7 ? ", weak sandboxing" : "")
      : s.kind === "app" ? "a desktop app, running with all your permissions" : "sandboxing unknown"
    var weak = score === null || score >= 9
    var status = !fw && weak ? "warn" : weak || !fw ? "info" : "ok"
    var tip = score !== null && s.unit ? ". Details: systemd-analyze security " + s.unit : ""
    rows.push({ id: "expose:" + (s.unit || name) + ":" + ports, label: "Reachable: " + name, status: status,
      unit: String(s.unit || ""), kind: String(s.kind || ""), scored: score !== null,
      detail: ports + " open to " + (REACH_TEXT[s.reach] || "the network") + "; " + sandbox
        + (fw ? ". The firewall decides who can connect" : ". No firewall is running") + tip })
  })
  if (rows.length === 0)
    rows.push({ id: "expose", label: "Reachable services", status: "ok",
      detail: "Nothing listens for other machines" + (parsed.localOnly > 0 ? " (" + parsed.localOnly + " sockets listen only on this computer or for its containers and VMs)" : "") })
  if (discovery.length > 0)
    rows.push({ id: "expose:discovery", label: "Network discovery", status: "info",
      detail: "Normal for a desktop (finding printers, screens, the router): " + discovery.join(", ") })
  return rows
}

// Trivy finding for a local container image. Field-shape-compatible with
// osvRow() on purpose (ecosystem/packages/version line up the same way)
// so it reuses OsvRowDelegate directly — image scanning and per-package
// OSV queries are different mechanisms, but the "ecosystem-ish · package
// version" row shape is the same, so no new delegate is needed.
function trivyRow(t) {
  return {
    type: "trivy",
    id: String(t.id || ""),
    severity: String(t.severity || "").toUpperCase(),
    packages: String(t.package || ""),
    fixed: String(t.fixedVersion || ""),
    unfixed: !t.fixedVersion,
    cves: (t.id && /^CVE-/.test(String(t.id))) ? [String(t.id)] : [],
    date: "",
    reference: "",
    ecosystem: String(t.image || ""),
    version: String(t.installedVersion || ""),
    description: String(t.title || ""),
    references: t.references || []
  }
}

function alertRow(a) {
  return {
    type: "alert",
    id: String(a.title || "").split(" ")[0] || "",
    severity: "",
    packages: "",
    fixed: "",
    unfixed: false,
    cves: [],
    date: String(a.date || ""),
    reference: String(a.link || ""),
    title: String(a.title || ""),
    link: String(a.link || "")
  }
}

// --- Build combined rows ---------------------------------------------------

// The real objects in parsed[key]; anything else in a feed is ignored.
function objectList(parsed, key) {
  var list = parsed ? parsed[key] : null
  if (!Array.isArray(list)) return []
  return list.filter(function(x) { return x !== null && typeof x === "object" && !Array.isArray(x) })
}

function buildRows(archParsed, kevParsed, nvdParsed, alertsParsed, osvParsed, ghsaParsed, trivyParsed, binParsed) {
  var rows = []
  var archList = objectList(archParsed, "advisories")
  for (var i = 0; i < archList.length; i++) rows.push(archRow(archList[i]))
  var openList = objectList(archParsed, "unconfirmed")
  for (var u = 0; u < openList.length; u++) rows.push(archRow(openList[u]))
  var kevList = objectList(kevParsed, "vulnerabilities")
  for (var j = 0; j < kevList.length; j++) rows.push(kevRow(kevList[j]))
  var nvdList = objectList(nvdParsed, "cves")
  for (var k = 0; k < nvdList.length; k++) rows.push(nvdRow(nvdList[k]))
  var alertList = objectList(alertsParsed, "advisories")
  for (var l = 0; l < alertList.length; l++) rows.push(alertRow(alertList[l]))
  var osvList = objectList(osvParsed, "findings")
  for (var m = 0; m < osvList.length; m++) rows.push(osvRow(osvList[m]))
  var ghsaList = objectList(ghsaParsed, "advisories")
  for (var n = 0; n < ghsaList.length; n++) rows.push(ghsaRow(ghsaList[n]))
  var trivyList = objectList(trivyParsed, "findings")
  for (var o = 0; o < trivyList.length; o++) rows.push(trivyRow(trivyList[o]))
  var binList = objectList(binParsed, "findings")
  for (var b = 0; b < binList.length; b++) rows.push(binaryRow(binList[b]))
  return rows
}

// --- Merge enrichment data into rows --------------------------------------

function epssMerge(rows, epssParsed) {
  if (!epssParsed || !epssParsed.scores) return rows
  var scores = epssParsed.scores
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i]
    var first = firstCve(row)
    if (first && scores[first]) {
      row.epss = String(scores[first].epss || "")
      row.epssPercentile = String(scores[first].percentile || "")
    }
  }
  return rows
}

function exploitMerge(rows, exploitdbParsed) {
  if (!exploitdbParsed || !exploitdbParsed.matches) return rows
  var matches = exploitdbParsed.matches
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i]
    var first = firstCve(row)
    if (first && matches[first]) {
      row.exploitTitles = matches[first]
    }
  }
  return rows
}

// Adds Metasploit/nuclei evidence (weapon-fetch) and marks rows whose CVE is
// in CISA KEV even when the row came from another feed (an Arch advisory or
// a Dev finding for a bug that is being exploited right now).
function weaponMerge(rows, weaponParsed, kevParsed, exploitedParsed) {
  var matches = weaponParsed && weaponParsed.ok === true && weaponParsed.matches ? weaponParsed.matches : {}
  // EUVD / VulnCheck (exploited-fetch): {CVE: ["EUVD", "VulnCheck"]}
  var exploited = exploitedParsed && exploitedParsed.ok === true && exploitedParsed.cves && typeof exploitedParsed.cves === "object"
    ? exploitedParsed.cves : {}
  var kev = {}
  objectList(kevParsed, "vulnerabilities").forEach(function(v) { if (v.cveID) kev[String(v.cveID)] = true })
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i]
    var cve = firstCve(row)
    if (!cve) continue
    // A program row bundles many CVEs: use the first one with any evidence.
    if (row.binary && row.cves.length > 1) {
      for (var c = 0; c < row.cves.length; c++) {
        var x = String(row.cves[c])
        if (kev[x] || exploited[x] || matches[x]) { cve = x; break }
      }
    }
    if (kev[cve]) row.inKev = true
    var by = exploited[cve]
    if (by && by.length > 0) row.exploitedBy = Array.prototype.slice.call(by).map(String)
    var w = matches[cve]
    if (w && typeof w === "object") {
      var rank = Number(w.m)
      if (w.m !== undefined && !isNaN(rank)) { row.msfRank = rank; row.msfName = String(w.mn || "") }
      if (w.n === true) row.nuclei = true
    }
  }
  return rows
}

var MSF_RANKS = { 600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual" }

// The single strongest piece of exploitation evidence for a row, strongest
// first: exploited in the wild > reliable Metasploit module (great or
// excellent) > any public exploit (other Metasploit modules, ExploitDB) >
// a nuclei template (scannable at scale). The Exploited tab's own KEV rows
// skip level 4, which their tab already says. level 0 = none.
function exploitEvidence(row) {
  if (!row) return { level: 0, label: "", reason: "" }
  if (row.type !== "kev" && (row.inKev || (row.exploitedBy && row.exploitedBy.length > 0))) {
    var who = (row.inKev ? ["CISA KEV"] : []).concat(row.exploitedBy || [])
    return { level: 4, label: "EXPLOITED", reason: "being exploited in the wild (" + who.join(", ") + ")" }
  }
  var msf = row.msfRank !== undefined && row.msfRank !== null ? Number(row.msfRank) : -1
  var rankName = MSF_RANKS[msf] || ""
  if (msf >= 500)
    return { level: 3, label: "METASPLOIT", reason: "ready-made Metasploit module (" + rankName + " reliability): " + (row.msfName || "") }
  if (msf >= 0)
    return { level: 2, label: "EXPLOIT", reason: "Metasploit module (" + rankName + " reliability): " + (row.msfName || "") }
  if (row.exploitTitles && row.exploitTitles.length > 0)
    return { level: 2, label: "EXPLOIT", reason: "public exploit on ExploitDB: " + row.exploitTitles[0] }
  if (row.nuclei)
    return { level: 1, label: "SCANNABLE", reason: "nuclei template: anyone can scan the internet for it" }
  return { level: 0, label: "", reason: "" }
}

// Set of normalized installed package names, cached by installedMap identity
// because installMerge runs on every enrichedRows recompute.
var _installedNamesKey = null
var _installedNames = null

function normalizeName(text) {
  return String(text || "").toLowerCase().replace(/[^a-z0-9+]+/g, "-").replace(/^-+|-+$/g, "")
}

function installedNameSet(installedMap) {
  if (_installedNamesKey === installedMap) return _installedNames
  var set = Object.create(null)
  Object.keys(installedMap).forEach(function(raw) {
    var n = normalizeName(raw).replace(/^lib32-/, "").replace(/-(bin|git)$/, "")
    set[n] = raw
    // freetype2 -> freetype, so a versioned package name still matches.
    var bare = n.replace(/[0-9]+$/, "")
    if (bare.length >= 5 && !set[bare]) set[bare] = raw
  })
  _installedNamesKey = installedMap
  _installedNames = set
  return set
}

// Asks fix-fetch about unconfirmed Arch rows and KEV rows matched to an
// installed package: "CVE:package[:last affected version]".
function fixArgs(rows) {
  var seen = Object.create(null), out = []
  var add = function(s) { if (!seen[s]) { seen[s] = true; out.push(s) } }
  rows.forEach(function(r) {
    if (r.type === "arch" && r.unconfirmed) {
      rowPackages(r).forEach(function(p) {
        r.cves.forEach(function(c) { add(c + ":" + p + ":" + r.lastAffected) })
      })
    } else if (r.type === "kev" && r.installed && r.matchedPackage) {
      add(r.id + ":" + r.matchedPackage)
    }
  })
  return out
}

function rowPackages(row) {
  return String(row.packages || "").split(";").map(function(p) { return p.split("=")[0] })
    .filter(function(p) { return p !== "" })
}

// Drops unconfirmed rows whose every CVE is proven patched in every listed
// package, and takes the INSTALLED tag off patched KEV rows.
function fixMerge(rows, fixParsed) {
  if (!fixParsed || fixParsed.ok !== true || !fixParsed.fixed) return rows
  var fixed = fixParsed.fixed
  return rows.filter(function(r) {
    if (r.type === "kev" && r.installed && fixed[r.id + "|" + r.matchedPackage]) {
      r.installed = false
      r.patched = true
    }
    if (r.type !== "arch" || !r.unconfirmed || r.cves.length === 0) return true
    var pkgs = rowPackages(r)
    return !(pkgs.length > 0 && pkgs.every(function(p) {
      return r.cves.every(function(c) { return !!fixed[c + "|" + p] })
    }))
  })
}

function installMerge(rows, installedMap) {
  if (!installedMap) return rows
  var names = installedNameSet(installedMap)
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i]
    if (row.type !== "kev") continue
    row.matchedPackage = kevMatchesInstalled(row.vendor, row.product, names)
    row.installed = row.matchedPackage !== ""
  }
  return rows
}

// Products whose Arch package name differs from the KEV product name.
var KEV_ALIASES = {
  "linux/kernel": ["linux", "linux-lts", "linux-zen", "linux-hardened"],
  "linux/linux-kernel": ["linux", "linux-lts", "linux-zen", "linux-hardened"],
  "google/chromium": ["chromium", "google-chrome"],
  "google/chromium-v8": ["chromium", "google-chrome"],
  "google/chrome": ["chromium", "google-chrome"],
  "google/chromium-v8-engine": ["chromium", "google-chrome"]
}

// Matches if the product is a whole installed package name, alone ("sudo") or
// with its vendor ("acme-widget"). Returns that package, or "".
// Never substring or vendor-only: those
// matched "Windows" to kwindowsystem. Matches by name, not version.
function kevMatchesInstalled(vendor, product, names) {
  var v = normalizeName(vendor)
  var parts = String(product || "").split(/,|\band\b/i)
  for (var i = 0; i < parts.length; i++) {
    var p = normalizeName(parts[i])
    if (!p) continue
    if (names[v + "-" + p]) return names[v + "-" + p]
    // One- and two-letter product names are too vague to match alone.
    if (p.length >= 3 && names[p]) return names[p]
    var aliases = KEV_ALIASES[v + "/" + p] || (v === "google" && p.indexOf("chromium") === 0 ? KEV_ALIASES["google/chromium"] : [])
    for (var k = 0; k < aliases.length; k++) if (names[aliases[k]]) return names[aliases[k]]
  }
  return ""
}

// --- Filtering -------------------------------------------------------------

function kevRecentFilter(rows, days) {
  if (!days || days <= 0) return rows
  var cutoff = new Date()
  cutoff.setDate(cutoff.getDate() - days)
  var cutoffStr = cutoff.toISOString().slice(0, 10)
  return rows.filter(function(r) {
    return String(r.date || "") >= cutoffStr
  })
}

// Confirmed advisories only: this drives notifications.
function archRows(rows) {
  return rows.filter(function(r) { return r.type === "arch" && !r.unconfirmed })
}

// Open advisories whose installed version is newer than the last one Arch
// recorded as affected. Shown, but never counted in the badge or notified.
function unconfirmedRows(rows) {
  return rows.filter(function(r) { return r.type === "arch" && r.unconfirmed })
}

function kevRows(rows) {
  return rows.filter(function(r) { return r.type === "kev" })
}

function nvdRows(rows) {
  return rows.filter(function(r) { return r.type === "nvd" })
}

function alertRows(rows) {
  return rows.filter(function(r) { return r.type === "alert" })
}

function ghsaRows(rows) {
  return rows.filter(function(r) { return r.type === "ghsa" })
}

// Installed dev packages OSV knows to be malicious, one entry per
// ecosystem+package+version (a package can match several MAL-/GHSA ids).
// Deliberately ignores the severity threshold, search and dismissals: an
// installed piece of malware always needs attention.
function maliciousPackages(osvParsed) {
  var seen = {}
  var out = []
  objectList(osvParsed, "findings").forEach(function(f) {
    var row = osvRow(f)
    if (!row.malicious) return
    var key = row.ecosystem + "\u001f" + row.packages + "\u001f" + row.version
    if (seen[key]) { seen[key].ids.push(row.id); return }
    seen[key] = { key: key, ecosystem: row.ecosystem, name: row.packages, version: row.version, ids: [row.id] }
    out.push(seen[key])
  })
  return out
}

// CISA's SSVC triage values (from cve-fetch's "ssvc" field) as a line for
// the CVE detail view, with a plain-language reading. Empty when CISA has
// not assessed the CVE, so the detail text is unchanged in that case.
function ssvcText(ssvc) {
  if (!ssvc || typeof ssvc !== "object") return ""
  var ex = String(ssvc.exploitation || "").toLowerCase()
  var au = String(ssvc.automatable || "").toLowerCase()
  var ti = String(ssvc.technicalImpact || "").toLowerCase()
  if (!ex && !au && !ti) return ""
  var verdict
  if (ex === "active") verdict = au === "yes" || ti === "total" ? "attacks are happening now: patch immediately" : "attacks are happening now: patch soon"
  else if (ex === "poc") verdict = "public exploit code exists: patch soon"
  else if (ex === "none") verdict = au === "yes" && ti === "total" ? "no known exploitation yet, but easy to mass-exploit if it starts" : "no known exploitation yet"
  else verdict = ""
  var fields = []
  if (ex) fields.push("exploitation " + ex)
  if (au) fields.push("automatable " + au)
  if (ti) fields.push("impact " + ti)
  return "CISA triage (SSVC): " + fields.join(" · ") + (verdict ? " — " + verdict : "") + "\n"
}

// eol-fetch items as Host-tab rows (same {id,label,status,detail} shape as
// posture-fetch checks). Already end-of-life is a warning; ending within 90
// days is a note.
var EOL_NAMES = { nodejs: "Node.js", python: "Python", ruby: "Ruby", go: "Go", linux: "Linux kernel",
  electron: "Electron", qt: "Qt", "docker-engine": "Docker Engine" }
// One row per release line and source: two mise installs of Node 25, or
// Arch's "electron" meta package next to the electron44 it points at, are
// one row listing both. The id names the release line, not the exact
// version, so a patch update within a dead line doesn't count as new.
function eolChecks(eolParsed) {
  var groups = [], byKey = {}
  objectList(eolParsed, "items").forEach(function(it) {
    var key = it.source === "flatpak" ? "flatpak:" + it.name : it.source + ":" + it.product + ":" + it.cycle
    if (!byKey[key]) { byKey[key] = { key: key, first: it, items: [] }; groups.push(byKey[key]) }
    byKey[key].items.push(it)
  })
  return groups.map(function(g) {
    var it = g.first
    var product = String(it.product || "")
    var nice = EOL_NAMES[product] || product
    var label = (it.eol ? "End of life: " : "Ending soon: ") + nice + " " + (it.cycle || "")
    var what = it.source === "mise"
      ? g.items.map(function(x) { return x.version }).join(", ") + " (mise)"
      : g.items.map(function(x) { return "package " + x.name + " " + x.version }).join(", ")
    var several = g.items.length > 1
    var detail
    if (it.source === "flatpak") detail = it.name + " — " + (it.note || "marked end-of-life by its remote")
    else if (it.eol) detail = what + (several ? " no longer get" : " no longer gets") + " security fixes"
      + (it.eolFrom ? " (since " + it.eolFrom + ")" : "") + ". Move to a supported release."
    else detail = what + (several ? " stop" : " stops") + " getting security fixes on " + it.eolFrom + "."
    return { id: "eol:" + g.key, label: label,
      status: it.eol ? "warn" : "info", detail: detail,
      source: String(it.source || ""), name: String(it.name || ""), product: product,
      versions: g.items.map(function(x) { return String(x.version) }) }
  })
}

// ext-fetch results as Host-tab rows: one per finding, plus one summary row
// saying what was checked (so a clean result is visible, not just silent).
var EXT_KINDS = { malicious: ["Malicious extension", "bad"], "hidden-code": ["Hidden code in extension", "bad"],
  sideloaded: ["Browser extension from outside the store", "warn"], unsigned: ["Unsigned browser add-on", "warn"] }
function extChecks(extParsed) {
  if (!extParsed || extParsed.ok !== true) return []
  var rows = objectList(extParsed, "findings").map(function(f) {
    var k = EXT_KINDS[f.kind] || ["Extension", "warn"]
    return { id: "ext:" + f.kind + ":" + f.where + ":" + f.id + ":" + (f.version || ""),
      label: k[0] + ": " + f.id, status: k[1], kind: String(f.kind || ""), extId: String(f.id || ""), where: String(f.where || ""),
      // Notified once per extension and finding, not per version: an update
      // that is still flagged is not news.
      notifyKey: "ext:" + f.kind + ":" + f.where + ":" + f.id,
      detail: f.where + (f.version ? " · " + f.version : "") + " — " + f.detail }
  })
  var parts = objectList(extParsed, "editors").concat(objectList(extParsed, "browsers"))
    .filter(function(e) { return e.count > 0 })
    .map(function(e) { return e.count + " " + (e.editor || e.browser) })
  if (parts.length === 0) return rows
  var unfinished = Array.isArray(extParsed.incomplete) ? extParsed.incomplete.map(String) : []
  var listNote = extParsed.listOk === false
    ? "Microsoft's malicious-extension list couldn't be downloaded, so only the hidden-code check ran"
    : "none on Microsoft's list of " + extParsed.listSize + " malicious extensions" + (rows.length === 0 && unfinished.length === 0 ? ", no hidden code" : "")
  if (unfinished.length > 0)
    listNote += ". Not fully scanned for hidden code: " + unfinished.slice(0, 5).join(", ")
      + (unfinished.length > 5 ? " and " + (unfinished.length - 5) + " more" : "")
  rows.unshift({ id: "ext:summary", label: "Extensions", status: extParsed.listOk === false || unfinished.length > 0 ? "unknown" : (rows.length > 0 ? "info" : "ok"),
    detail: "Checked " + parts.join(", ") + ": " + listNote })
  return rows
}

// pkgbuild-fetch results as Host-tab rows: one per finding, plus a summary.
var PKGBUILD_KINDS = {
  "pipe-to-shell": "downloads a script and runs it",
  "hidden-code": "decodes or evaluates hidden code",
  "paste-host": "uses a paste site or Discord as a download source",
  "raw-ip": "downloads from a bare IP address",
  "inline-script": "runs inline network code",
  "install-download": "its root install script downloads something",
  "build-download": "downloads outside its checksummed sources while building" }
function pkgbuildChecks(parsed) {
  if (!parsed || parsed.ok !== true) return []
  var rows = objectList(parsed, "findings").map(function(f) {
    return { id: "pkgbuild:" + f.package + ":" + f.kind + ":" + f.line, label: "AUR package " + f.package + " " + (PKGBUILD_KINDS[f.kind] || f.kind),
      package: String(f.package || ""), kind: String(f.kind || ""),
      // Notified once per package and kind of warning: the line number moves
      // whenever the script is edited around it.
      notifyKey: "pkgbuild:" + f.package + ":" + f.kind,
      status: f.status === "warn" ? "warn" : "info",
      detail: f.file + ", line " + f.line + ": " + String(f.text || "").replace(/^\s+/, "") }
  })
  if (!parsed.packages) return rows
  var warns = rows.filter(function(r) { return r.status === "warn" }).length
  rows.unshift({ id: "pkgbuild:summary", label: "AUR build scripts", status: warns > 0 ? "info" : "ok",
    detail: "Checked the install scripts of " + parsed.packages + " foreign package" + (parsed.packages === 1 ? "" : "s")
      + " and " + parsed.withBuildScript + " cached build script" + (parsed.withBuildScript === 1 ? "" : "s")
      + (warns > 0 ? "" : ": no known warning signs") + ". A pattern check catches common tricks, not every one." })
  return rows
}

// integrity-fetch result as Host-tab rows.
var INTEGRITY_SETUP = "sudo ~/.config/omarchy/plugins/cyber.sentry/integrity-install"
function integrityChecks(parsed) {
  if (!parsed) return []
  var label = "Package file integrity"
  // Said in the tab too: a missing row would look like nothing to report.
  if (parsed.ok !== true)
    return [{ id: "integrity", label: label, status: "unknown", detail: "Not checked: " + (sourceError(parsed) || "the result can't be read") }]
  if (parsed.available === false)
    return [{ id: "integrity", label: label, status: "info",
      detail: "Not set up: it checks every installed file against pacman's records weekly, which needs root. To set it up, run: " + INTEGRITY_SETUP }]
  if (parsed.pending)
    return [{ id: "integrity", label: label, status: "info", detail: "Set up; the first check is still running" }]
  var files = Array.isArray(parsed.files) ? parsed.files : []
  var changed = files.filter(function(f) { return f.kind === "changed" })
  var when = parsed.ageDays === 0 ? "today" : parsed.ageDays === 1 ? "yesterday" : parsed.ageDays + " days ago"
  var rows = []
  if (parsed.stale)
    rows.push({ id: "integrity:stale", label: label, status: "warn",
      detail: "Last checked " + when + ": the weekly timer isn't running (systemctl status cyber-sentry-integrity.timer)" })
  if (changed.length > 0) {
    rows.push({ id: "integrity:changed:" + changed.map(function(f) { return f.path }).join(","), label: "Changed package files", status: "warn",
      packages: changed.map(function(f) { return String(f.package) }).filter(function(p, i, a) { return a.indexOf(p) === i }),
      files: changed.map(function(f) { return f.path + " (" + f.package + ": " + f.why + ")" }),
      detail: "These no longer match what their package installed — reinstall the package (sudo pacman -S <name>) unless you changed them yourself:\n"
        + changed.slice(0, 8).map(function(f) { return f.path + " (" + f.package + ": " + f.why + ")" }).join("\n")
        + (changed.length > 8 ? "\n+" + (changed.length - 8) + " more" : "") })
  } else if (!parsed.stale) {
    var notes = []
    if (parsed.perms > 0) notes.push(parsed.perms + " with different permissions or owner")
    if (parsed.other > 0) notes.push(parsed.other + " other changed file" + (parsed.other === 1 ? "" : "s") + " outside program folders")
    if (parsed.missing > 0) notes.push(parsed.missing + " missing")
    rows.push({ id: "integrity", label: label, status: "ok",
      detail: "No program, library or boot files changed (checked " + when + ")" + (notes.length ? ". Also: " + notes.join(", ") : "") })
  }
  return rows
}

// Dev tab note when there were more packages than one check looks up.
function osvLimitNote(parsed) {
  var n = sourceOk(parsed) ? Number(parsed.overLimit) || 0 : 0
  return n > 0 ? n + (n === 1 ? " package was" : " packages were") + " not checked: only the first " + parsed.scanned + " are looked up." : ""
}

function osvRows(rows) {
  return rows.filter(function(r) { return r.type === "osv" })
}

function trivyRows(rows) {
  return rows.filter(function(r) { return r.type === "trivy" })
}

// --- Sorting ---------------------------------------------------------------

function sortBySeverity(rows) {
  var copy = rows.slice()
  copy.sort(function(x, y) {
    var d = severityRank(y.severity) - severityRank(x.severity)
    if (d !== 0) return d
    return String(y.date).localeCompare(String(x.date))
  })
  return copy
}

function sortByDateDesc(rows) {
  var copy = rows.slice()
  copy.sort(function(x, y) { return String(y.date).localeCompare(String(x.date)) })
  return copy
}

function sortByEpssDesc(rows) {
  var copy = rows.slice()
  copy.sort(function(x, y) {
    var ex = parseFloat(x.epss || "0")
    var ey = parseFloat(y.epss || "0")
    if (ey !== ex) return ey - ex
    return String(y.date).localeCompare(String(x.date))
  })
  return copy
}

function sortByName(rows) {
  var copy = rows.slice()
  copy.sort(function(x, y) { return String(x.name).localeCompare(String(y.name)) })
  return copy
}

// --- Helpers ---------------------------------------------------------------

// Parses `pacman -Q`/`pacman -Qm`-style "name version" lines. Shared by
// installedProcess and aurProcess so the two pacman-output parsers can't
// silently drift apart.
function parsePackageList(text) {
  var out = []
  var lines = String(text || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var parts = lines[i].split(" ")
    if (parts.length >= 2 && parts[0]) out.push({ name: parts[0], version: parts[1] })
  }
  return out
}

// `flatpak list --app --columns=application,version` output: one
// tab-separated "app-id<TAB>version" pair per line. A missing version
// (some runtimes/apps don't report one) still yields a row with an empty
// version rather than being dropped, unlike parsePackageList's pacman
// case — flatpak app IDs are unambiguous without one.
function parseFlatpakList(text) {
  var out = []
  var lines = String(text || "").split("\n")
  for (var i = 0; i < lines.length; i++) {
    var parts = lines[i].split("\t")
    if (parts[0]) out.push({ name: parts[0], version: parts[1] || "" })
  }
  return out
}

// Combines AUR and Flatpak package lists into one, each entry tagged with
// where it came from, sorted by name — both are "not covered by Arch
// Security Tracker" for the same reason (neither is an official
// [core]/[extra] package), so they share one tab.
function foreignPackages(aurList, flatpakList) {
  var tagged = []
  for (var i = 0; i < aurList.length; i++) {
    tagged.push({ name: aurList[i].name, version: aurList[i].version, source: "AUR" })
  }
  for (var j = 0; j < flatpakList.length; j++) {
    tagged.push({ name: flatpakList[j].name, version: flatpakList[j].version, source: "Flatpak" })
  }
  return sortByName(tagged)
}

// For text handed to Omarchy parts that may read it as markup (the bar
// tooltip, notifications): no tag can survive without angle brackets.
// Text for an argument after omarchy-notification-send's options. The sender
// reads a title or body that is exactly an option name ("--exec", "-u",
// "--image" …) as that option and exits, so a feed entry with such a
// description would silently drop its own alert. A leading space keeps any
// text starting with "-" from ever matching an option.
function notifyText(text, max) {
  var t = safeText(text, max)
  return t.charAt(0) === "-" ? " " + t : t
}

function safeText(text, max) {
  return String(text === undefined || text === null ? "" : text)
    .replace(/</g, "\u2039").replace(/>/g, "\u203a").slice(0, max || 500)
}

function firstCve(row) {
  // Deliberately duck-typed rather than Array.isArray(): rows read back out
  // of a ListView delegate's `modelData` marshal `cves` into a QML sequence
  // type that fails Array.isArray() even though it's a real, indexable,
  // non-empty list — Array.isArray() here silently treated every on-screen
  // row as CVE-less.
  if (row && row.cves && row.cves.length > 0) return String(row.cves[0])
  return ""
}

function hasExploit(row) {
  return !!(row && ((row.exploitTitles && row.exploitTitles.length > 0)
    || (row.msfRank !== undefined && row.msfRank !== null)))
}

// Remediation is only ever a full-system update (never a per-package install) —
// Arch does not support upgrading one package in isolation from a stale sync
// state without risking a partial-upgrade break. The command is therefore a
// fixed constant; packages/version are for display only, never interpolated
// into a shell command.
function archFixState(row) {
  if (!row || row.type !== "arch" || row.unfixed || !row.fixed) return null
  return { command: "sudo pacman -Syu", packages: row.packages || "", version: row.fixed }
}

// Headline for the System tab: of the currently-visible affected Arch
// packages, how many are already cleared by one `sudo pacman -Syu` (a
// released fix exists) versus still open (no fix yet, or unfixed/vulnerable
// with no released version). Same "always a full-system update" rule as
// archFixState — this only counts, it never composes a different command.
function fixableSummary(rows) {
  var archOnly = rows.filter(function(r) { return r && r.type === "arch" && !r.unconfirmed })
  var fixable = archOnly.filter(function(r) { return !r.unfixed && r.fixed }).length
  return { fixable: fixable, total: archOnly.length }
}

function epssColor(epss) {
  var v = parseFloat(epss || "0")
  if (v >= 0.9) return "#e5484d"  // critical red
  if (v >= 0.7) return "#f76b15"  // high orange
  if (v >= 0.4) return "#ffb020"  // medium yellow
  if (v >= 0.1) return "#0091ff"  // low blue
  return ""
}

function epssLabel(epss) {
  var v = parseFloat(epss || "0")
  if (v <= 0) return ""
  return Math.round(v * 100) + "%"
}

// Composite "how dangerous is this, really" signal, blending four things a
// user would otherwise have to mentally combine themselves: KEV membership
// (already known to be exploited in the wild — the strongest single
// signal), the ransomware flag, whether a public exploit is on file, and
// the EPSS exploit-probability score. Points are additive and deliberately
// generous for KEV/ransomware since those are near-certainties rather than
// probabilities; two lesser signals together (e.g. a public exploit plus
// moderate EPSS) can still cross into HIGH the same way one strong signal
// does.
function riskScore(row) {
  var points = 0
  var reasons = []
  if (!row) return { tier: "LOW", points: 0, reasons: reasons }

  if (row.type === "kev" || row.inKev) {
    points += 40
    reasons.push("actively exploited in the wild (CISA KEV)")
  } else if (row.exploitedBy && row.exploitedBy.length > 0) {
    points += 40
    reasons.push("reported exploited in the wild (" + row.exploitedBy.join(", ") + ")")
  }
  if (row.ransomware) {
    points += 30
    reasons.push("used in ransomware campaigns")
  }
  // Exploit evidence overlaps (one bug is often in Metasploit, ExploitDB and
  // nuclei at once), so only the strongest kind scores, not the sum.
  var msf = row.msfRank !== undefined && row.msfRank !== null ? Number(row.msfRank) : -1
  var exploitPoints = 0
  if (msf >= 500) { exploitPoints = 30; reasons.push("reliable Metasploit module") }
  else if (msf >= 0 || (row.exploitTitles && row.exploitTitles.length > 0)) { exploitPoints = 20; reasons.push("public exploit available") }
  else if (row.nuclei) { exploitPoints = 10; reasons.push("scannable at scale (nuclei template)") }
  points += exploitPoints
  var epss = parseFloat(row.epss || "0")
  if (!isNaN(epss) && epss > 0) {
    if (epss >= 0.5) {
      points += 20
      reasons.push("EPSS " + Math.round(epss * 100) + "% likely to be exploited")
    } else if (epss >= 0.1) {
      points += 10
      reasons.push("EPSS " + Math.round(epss * 100) + "% likely to be exploited")
    }
  }

  var tier = "LOW"
  if (points >= 50) tier = "CRITICAL"
  else if (points >= 30) tier = "HIGH"
  else if (points >= 10) tier = "ELEVATED"

  return { tier: tier, points: points, reasons: reasons }
}

// --- Notification helpers --------------------------------------------------

// A row is notifiable the first time it appears, or when it reappears after
// being missing from this source's successful fetches for at least
// cooldownMs. notified[id] is the last time the row was seen (the caller
// refreshes it for every row still present), and prevSeenAt is when this
// source last fetched successfully (0 if unknown, e.g. after a shell reload).
// A row that's simply still present is never re-notified, and a failed fetch
// or paused scheduler doesn't count as the row going away.
function newNotifiable(rows, notified, prevSeenAt, cooldownMs) {
  var out = []
  for (var i = 0; i < rows.length; i++) {
    var last = notified[rows[i].id]
    if (last === undefined || (prevSeenAt > 0 && prevSeenAt - last >= cooldownMs)) out.push(rows[i])
  }
  return out
}

function markAllSeen(rows, notified, now) {
  for (var i = 0; i < rows.length; i++) {
    notified[rows[i].id] = now
  }
}

function notificationText(row) {
  if (row.type === "arch") {
    var headline = "Affected: " + row.id + " (" + row.severity + ")"
    var body = row.packages + (row.fixed ? " — fix " + row.fixed : " — no fix released")
    if (row.typeName) body += " · " + row.typeName
    return { headline: headline, body: body }
  }
  if (row.type === "nvd") {
    return {
      headline: "Recent CVE: " + row.id + " (" + row.severity + " " + (row.score || "") + ")",
      body: (row.description || "").slice(0, 120)
    }
  }
  if (row.type === "alert") {
    return {
      headline: "Alert: " + (row.title || row.id),
      body: row.link || ""
    }
  }
  // KEV
  var kevHeadline = "Exploited in the wild: " + row.id
  var kevBody = (row.vendor ? row.vendor + " " : "") + (row.product ? row.product + " — " : "") + row.name
  if (row.ransomware) kevBody += " · ransomware"
  if (row.installed) kevBody += " · INSTALLED"
  return { headline: kevHeadline, body: kevBody }
}

// --- Formatting ------------------------------------------------------------

function timeAgo(iso, now) {
  if (!iso) return ""
  var t = new Date(iso).getTime()
  if (isNaN(t)) return iso
  var sec = Math.max(0, Math.round((now - t) / 1000))
  if (sec < 60) return sec + "s ago"
  var min = Math.round(sec / 60)
  if (min < 60) return min + "m ago"
  var hr = Math.round(min / 60)
  if (hr < 24) return hr + "h ago"
  return Math.round(hr / 24) + "d ago"
}

function shortDate(iso) {
  if (!iso) return ""
  return String(iso).slice(0, 10)
}

// --- State management ------------------------------------------------------

function pruneNotified(notified, maxAgeMs) {
  var now = Date.now()
  var keys = Object.keys(notified)
  for (var i = 0; i < keys.length; i++) {
    if (now - notified[keys[i]] > maxAgeMs) delete notified[keys[i]]
  }
}

function sourceOk(parsed) {
  return parsed ? parsed.ok === true : false
}

// Pill text for a source that has reported: a plain "ok" only when the data
// is both fresh and complete.
function sourceState(parsed) {
  if (!sourceOk(parsed)) return "error"
  if (parsed.stale === true) return "stale"
  if (parsed.failed > 0 || parsed.overLimit > 0) return "partial"
  return "ok"
}

function sourceError(parsed) {
  return parsed && parsed.error ? String(parsed.error) : ""
}

function sourceCount(parsed) {
  if (!parsed) return 0
  if (parsed.ok === true) return parsed.count || 0
  return 0
}

function checkedAt(parsed) {
  return parsed && parsed.checkedAt ? String(parsed.checkedAt) : ""
}

// --- Trend history -----------------------------------------------------

// Appends a snapshot point and caps the array length, dropping the oldest
// points first. History is a flat array of {t, badgeCount, kevCount}.
function appendHistoryPoint(history, point, maxPoints) {
  var next = Array.isArray(history) ? history.slice() : []
  next.push(point)
  if (maxPoints > 0 && next.length > maxPoints) next = next.slice(next.length - maxPoints)
  return next
}

// Converts history's badgeCount series into pixel coordinates scaled to fit
// width x height (with padding so the line never touches the edges), for a
// Canvas to stroke as a polyline. A flat (all-equal) series renders as a
// centered horizontal line rather than dividing by zero.
function sparklinePoints(history, width, height, padding) {
  var pts = Array.isArray(history) ? history : []
  if (pts.length === 0) return []
  var values = pts.map(function(p) { return Number(p.badgeCount) || 0 })
  var min = Math.min.apply(null, values)
  var max = Math.max.apply(null, values)
  var pad = padding || 0
  var innerW = Math.max(1, width - pad * 2)
  var innerH = Math.max(1, height - pad * 2)
  var range = max - min
  return values.map(function(v, i) {
    var x = pad + (values.length === 1 ? innerW / 2 : (i / (values.length - 1)) * innerW)
    var y = range === 0 ? pad + innerH / 2 : pad + innerH - ((v - min) / range) * innerH
    return { x: x, y: y }
  })
}

// --- Do-not-disturb ------------------------------------------------------

// "HH:MM" -> minutes since midnight, or null if unparsable so callers can
// fail open (treat as "not in DND") rather than misbehave on a bad setting.
function parseHm(hm) {
  var m = /^(\d{1,2}):(\d{2})$/.exec(String(hm || "").trim())
  if (!m) return null
  var h = parseInt(m[1], 10), mm = parseInt(m[2], 10)
  if (h < 0 || h > 23 || mm < 0 || mm > 59) return null
  return h * 60 + mm
}

// True if `now` falls within the [start, end) window, handling both a
// same-day window and one that spans midnight (e.g. 22:00-07:00).
function isWithinDnd(start, end, now) {
  var s = parseHm(start)
  var e = parseHm(end)
  if (s === null || e === null || s === e) return false
  var nowMinutes = now.getHours() * 60 + now.getMinutes()
  if (s < e) return nowMinutes >= s && nowMinutes < e
  return nowMinutes >= s || nowMinutes < e
}
