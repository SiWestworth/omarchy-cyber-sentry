# Cyber Sentry

A [Quickshell](https://quickshell.outfoxxed.me/) / [Omarchy](https://omarchy.org/) bar widget that answers the one question every developer asks after reading a headline about a CVE: **does this affect my machine?**

It correlates live security data against the packages actually installed on this machine (`pacman -Q`) and shows you what matters — not noise.

## What's new in 2.8.0

- **Pop-out window:** the window button in the panel header, next to the pause switch (or `o`), opens the panel in
  a normal window you can resize, and the tab lists grow to fill it. See
  [Pop-out window](#pop-out-window).
- **Works on Omarchy 4.6 (Qt 6.12)**, and on left/right (vertical) bars: the
  badge stays inside the bar.
- **Fewer false alarms for Go programs:** when
  [govulncheck](https://go.dev/doc/tutorial/govulncheck) is installed, Go
  advisories whose vulnerable code isn't built into the program are left out.
- **Old Go programs are named, not skipped:** programs built before Go 1.18
  can't be checked, and a note under the Dev tab list now says which ones.
- **Quieter notifications:** an editor extension or AUR build script that is
  still flagged after an update doesn't notify you again.

## Screenshots

<p align="center">
  <img src="screenshots/exploited.png" width="380" alt="Exploited tab: CISA KEV entries with composite risk badges and EPSS scores">
  <img src="screenshots/host.png" width="380" alt="Host tab: package signatures, firewall, open ports, Secure Boot and disk encryption checks">
  <img src="screenshots/host-detail.png" width="380" alt="Host detail view: what a check looks at and why it matters">
  <img src="screenshots/dev-programs.png" width="380" alt="Dev tab: Go programs with known vulnerabilities (names blurred)">
  <img src="screenshots/alerts.png" width="380" alt="Alerts tab: NCSC-NL vendor security advisories">
  <img src="screenshots/foreign.png" width="380" alt="Foreign tab: AUR and Flatpak packages not covered by Arch Security Tracker (names blurred)">
  <img src="screenshots/cve-detail.png" width="380" alt="CVE detail overlay with severity, CISA triage, references, and a Copy report button">
</p>

<sub>Package and program names in the Dev and Foreign screenshots are blurred.</sub>

## What it watches

| Source | What it tells you |
|---|---|
| **Arch Security Tracker** | Advisories for your installed packages — only those with a version *below* the fixed version, or with no fix released yet. Open entries where your version is newer than the last one Arch recorded as affected are listed as **unconfirmed**: shown, but never counted in the badge or notified. |
| **CISA KEV** | Every vulnerability the U.S. government's CISA knows is being actively exploited in the wild, updated as new entries are added. Marked as installed when the product name matches a whole installed package name. This checks the name only, not the version. |
| **NVD (recent)** | Recently published High/Critical CVEs from the National Vulnerability Database's REST API. |
| **GHSA (recent)** | Recent High/Critical GitHub Security Advisories, merged into the Recent tab alongside NVD (deduplicated by CVE) — often lands days before NVD enriches the matching CVE, and is the canonical source for ecosystem/Actions advisories that never get a CVE at all. |
| **EPSS** | Exploit-probability scores enriching every CVE-bearing row, so you can tell "technically vulnerable" from "actually likely to be exploited." |
| **ExploitDB** | Flags rows that have a known public exploit on file. |
| **EUVD / VulnCheck** | Extra "being exploited" lists keyed by CVE: ENISA's EU Vulnerability Database (free, no key; it currently lists about 40 exploited CVEs that CISA KEV doesn't) and, if you add a free token in settings, VulnCheck KEV. A match tags the row **EXPLOITED** and names the source. |
| **Metasploit / nuclei** | Whether a ready-made Metasploit exploit module exists (and how reliable it is), or a nuclei template that lets anyone scan the internet for the bug. Both indexes are free public files on GitHub, cached weekly (Metasploit) and daily (nuclei). |
| **NCSC-NL Alerts** | Vendor security advisories from the Dutch National Cyber Security Centre. |
| **cve.org** | On-demand detail lookup: click any row to pull the full CVE description, severity score, and references. |
| **OSV.dev** | Scans your globally-installed pip/npm/cargo/go packages against OSV.dev's vulnerability database — coverage Arch Security Tracker can't provide, since it only tracks official Arch packages. |

## AUR / Flatpak coverage

Arch Security Tracker only tracks official `[core]`/`[extra]` repo packages — it
has no per-package/per-version correlation for anything installed from the AUR,
another foreign repo, or Flatpak (a completely separate, sandboxed package
system outside pacman entirely). Cyber Sentry surfaces that gap explicitly with
a dedicated **Foreign** tab listing every AUR/foreign-repo package
(`pacman -Qm`) and every installed Flatpak app (`flatpak list`, skipped
gracefully if Flatpak isn't installed), each tagged with its source, so you
know exactly which packages fall outside precise coverage rather than
assuming they're silently "clean." These packages are never counted toward
the affected-package badge — they're not detected threats, just uncovered
ones.

## Dev-package coverage (pip/npm/cargo/go)

The **Dev** tab scans whichever of pip, npm, cargo, and Go are actually
present on this machine — each is independently optional, nothing errors if
you don't have all four — and queries [OSV.dev](https://osv.dev) for each
globally-installed package (`pip inspect`, `npm ls -g`, `cargo install --list`,
and the module info embedded in binaries under `~/go/bin`). Node and Python installed through mise are scanned too.

Only packages known to come from the public registries are sent (setting on
by default). These stay on your machine:

- npm and pip packages whose registry can't be confirmed. npm (7 and later)
  and pip don't record which registry a global package was downloaded from,
  so a package without npm's public-registry record, and every pip package
  without a `direct_url`, could have come from a private registry. In
  practice this means most npm and pip global packages are not checked. Go
  programs in `~/go/bin` not installed with `go install module@version` are
  held back the same way (see the program check below). To check them
  anyway, turn on "Also send packages whose public origin can't be
  confirmed"; the rules below still apply then. cargo records the registry
  of each crate, and crates.io crates are sent.

- packages installed from a folder, a git repository or a URL: `cargo
  install --path` or `--git`, `npm i -g ./dir` or `npm link`, and pip
  installs that record a `direct_url` (`pip install ./dir`, `git+https://…`);
  a local path is never sent, even with the setting off
- npm packages resolved from another registry, and `@scopes` your `.npmrc`
  sends to another registry
- every npm package when npm's default registry is changed, and every pip
  package when pip is set to another or an extra index (`index-url`,
  `extra-index-url`, `find-links`), since any of them could then be private
- every package of an ecosystem whose settings file (`.npmrc`, `pip.conf`)
  exists but can't be read
- private Go modules in `~/go/bin`, by the same rule as below

This is
deliberately scoped to *global* installs only, not arbitrary project
directories, so it needs zero configuration and stays fast. Note this is a
genuinely separate coverage area from the rest of the panel: OSV.dev has no
"Arch Linux" ecosystem, so it complements Arch Security Tracker rather than
overlapping it — official Arch packages are still Arch Security Tracker's
job.

## Recent tab: NVD + GHSA merged

The **Recent** tab combines NVD's recent High/Critical CVEs with GitHub's
recent High/Critical Security Advisories (GHSA) into one feed, sorted by
severity together. If the same CVE shows up in both sources, only the NVD
entry is kept — GHSA rows only add to the list when they cover something
NVD doesn't yet (or never will, for advisories with no CVE assigned at
all). GHSA rows show the affected ecosystem and package inline (e.g.
`[npm · lodash]`) so you can tell them apart from NVD's plain CVE rows at a
glance. This is deliberately *not* limited to the ecosystems the Dev tab
scans — GHSA also covers RubyGems, Maven, NuGet, Composer, GitHub Actions,
and more, none of which this panel scans your machine for directly, so
Recent works as a broader "what's happening" feed rather than a
per-package correlation like the Dev tab.

## One-click remediation

When an Arch Security Tracker advisory has a released fix, its CVE detail view
shows the affected package(s), the fixed version, and a ready-to-run
`sudo pacman -Syu` command with **Copy** and **Run in terminal** buttons. The
command is always a full system update, never a per-package install — Arch
doesn't support safely upgrading a single package in isolation from a stale
sync state — and nothing ever runs without you explicitly clicking it; "Run in
terminal" opens a floating terminal so you confirm and enter your own `sudo`
password interactively.

The System tab also shows a headline rollup above the list — "N of M
affected packages are cleared by running: `sudo pacman -Syu`" — with the
same Copy/Run in terminal buttons, so you don't have to open each advisory
individually to find out that one command clears most (or all) of them.

## Copy as report

Every CVE detail view has a **Copy report** button next to Close, for
pasting into a writeup, ticket, or chat without retyping anything: it
copies the title, full description, severity, and references (plus the
fix command, when one's available) as plain text — the same content
already on screen, just packaged for pasting elsewhere.

## Kernel reboot check

A **KERNEL** label and a banner tell you when the kernel you are running has
been updated and needs a reboot. This needs no extra program. If `needrestart`
is installed, it is used instead. Other installed kernels are ignored.

## Patched items clear themselves

Unconfirmed Arch warnings are checked against cve.org, Debian (through OSV.dev)
and NVD. A warning disappears only when a source names a fixed version for
every CVE in it and you have that version or newer. The INSTALLED tag on an
exploited bug clears the same way. Both are rechecked shortly after pacman runs.

## AUR, restart and firmware checks

- **AUR:** compares your foreign packages with Arch's list of AUR packages
  tampered with in 2026. The list is downloaded whole, so your package names
  stay on your computer. A match is a name match: check the install date. The
  list covers known incidents only, so no match does not prove a package safe.
- **Restart:** lists your own programs still using a library that an update
  replaced. It uses no admin rights, so system programs are not covered.
- **Firmware:** lists updates found by `fwupd`, and installs nothing. It shows
  **stale** when fwupd's own list is over 14 days old and can't be refreshed
  without a password.

A **?** on the shield means a check failed, so the result is incomplete.

## Host tab (how this machine is set up)

The other tabs ask "which installed software has known holes". The **Host**
tab asks how well the machine itself is set up. Every check reads only what
your user can read, needs no admin rights or network, and runs in under a
second:

| Check | Flags |
|---|---|
| Package signatures | A pacman repo set to `SigLevel = Never` (**bad**), or one accepting unsigned packages or trusting any key (`Optional`, `TrustAll`) |
| Firewall | No firewall running, or ufw's service running with ufw itself disabled |
| Open network ports | TCP services listening beyond this machine. Loopback and Docker/libvirt bridge addresses are skipped. With a firewall on, this is shown as a note, not a warning |
| Secure Boot | Off, or firmware left in Setup Mode (no keys enrolled) |
| Disk encryption | `/`, `/home` or swap not on an encrypted (LUKS) device; zram is ignored |
| Kernel hardening | Standard protections switched off (`fs.protected_*`, `ptrace_scope`). Lockdown and `kptr_restrict` are suggestions only |
| SSH server | Only when sshd is running: password or root logins allowed. Reads drop-ins first, the way sshd does |
| Malware leftovers | The `rat-agent` service from the July 2025 AUR malware, or a non-empty `/etc/ld.so.preload` (**bad**) |
| Autostart entries | Services, autostart files, pacman hooks, `profile.d` scripts and Hyprland `exec`/`exec-once` lines (in Lua configs, lines that start a program, key bindings aside) that are new since you last accepted. Files a package installed are left out. The first run records what is there; **Accept** marks new entries as yours |

Only **bad** results count toward the bar badge and send a notification, so
a deliberate choice such as Secure Boot off doesn't keep the icon lit.
Warnings show in the tab, the tab count and the summary line. New autostart
entries also notify once each. The accepted list is kept in
`~/.local/state/omarchy/settings/cyber-sentry-persistence.txt`.

## End-of-life software (also in the Host tab)

Once a release line is end-of-life, its new security holes are never fixed,
and often never even checked against it, so CVE feeds go quiet about it.
The Host tab adds a row for each installed piece of software that has reached
end-of-life (a warning) or will within 90 days (a note), using
[endoflife.date](https://endoflife.date)'s free release data, cached daily:

- **pacman packages** that endoflife.date links to the same package name,
  plus known renames: `linux`/`linux-lts`/`linux-zen` → Linux,
  `electron43` → Electron 43, `nodejs-lts-*` → Node.js, `docker` → Docker
  Engine, `qt5-base`/`qt6-base` → Qt, and PostgreSQL, MariaDB, PHP, Go, nginx,
  Redis, Valkey, MySQL and MongoDB.
- **mise installs** of Node, Python, Ruby and Go (each real version folder;
  alias links such as `latest` are skipped).
- **Flatpak runtimes** that `flatpak info` reports as End-of-life, with the
  remote's own message (usually what to move to).

A release line endoflife.date doesn't know yet is left out rather than
guessed. A newly end-of-life item notifies once; these rows never count
toward the bar badge.

## Editor and browser extensions (also in the Host tab)

Extensions run with your editor's or browser's full access, and in 2025-26
the GlassWorm campaign used Open VSX and VS Code extensions to steal tokens,
credentials and crypto wallets. The Host tab checks:

- **Editors** (VS Code, Insiders, Code - OSS, VSCodium, Cursor, Windsurf):
  - installed extension ids against the malicious-extension list VS Code
    itself downloads from Microsoft (free, cached daily). The list is
    downloaded whole, so your extension list never leaves the machine. It
    covers the Visual Studio Marketplace; something pulled only from Open VSX
    may be missing.
  - every `.js`/`.cjs`/`.mjs` file for a run of 20 or more invisible Unicode
    variation selectors, the way GlassWorm hid its code. Emoji use them one
    at a time, so this doesn't fire on normal code. Each installed version is
    scanned once. An extension too big to scan in a minute is named as not
    fully scanned.
- **Chromium, Brave, Chrome, Vivaldi, Edge:** extensions loaded unpacked or
  from the command line from outside the system and Omarchy folders.
- **Firefox, LibreWolf, Zen, Floorp:** add-ons in your profile without a
  valid Mozilla signature (only possible when signing checks are turned off).

A malicious or hidden-code finding counts toward the bar badge and sends an
urgent notification; the browser findings are warnings to check. A clean
result shows as one row saying what was checked.

## Go and Rust programs (Dev tab)

A Go or Rust program carries its libraries inside its one file. Updating a
library does nothing for a program built with the old version; only
updating or rebuilding the program fixes it. Arch rebuilds its own packages, but
nobody does that for programs in `~/.local/bin`, `~/go/bin`, `~/.cargo/bin`,
`/usr/local`, `/opt` or mise, or for AUR / foreign packages (often prebuilt
`-bin` releases). This checks those:

- **Go:** the Go version and every module, read from the build information
  every Go program carries (what `go version -m` prints; no Go install
  needed).
- **Rust:** the full dependency list when the program was built with
  `cargo auditable`. Otherwise it reads crate names and versions from the
  program's panic messages, which finds most crates but not all.

The library names and versions (never file names or paths) are checked
against OSV.dev, like the pip/npm checks. Private Go modules are never sent
(setting on by default; OSV.dev has no advisories for them anyway):

- modules matching `GOPRIVATE`, `GONOSUMDB` or `GONOPROXY`, from your
  environment, from Go's settings file (what `go env -w` writes, found the
  way Go finds it: `$GOENV`, else `~/.config/go/env`) and from
  `$GOROOT/go.env`, matched the way Go matches them (`[a-z]` classes, `\`
  escapes and a trailing `/` included). A pattern Go can't read, or a
  settings file that exists but can't be read, holds back every Go module,
  so a mistake never sends what it was meant to hide. The bar doesn't see
  variables set only in your shell's startup file (`~/.bashrc`): set
  `GOPRIVATE` with `go env -w`, or in the plugin's own setting below
- every module of a Go program not installed with `go install
  module@version`, unless another program that was contains it too. Only
  that kind of install records a checksum and no checkout details, so only
  then did Go check its modules against the public database. A program built
  from a checkout (a local build, and most release downloads) may carry
  private modules from its `go.sum` that were never checked, whatever
  `GOPRIVATE` says. In practice most Go programs' modules are not checked by
  default; the Go version itself always is. The "Also send packages whose
  public origin can't be confirmed" setting sends them, with the other rules
  here still applied
- every Go module when `GOSUMDB` is `off` or points to another checksum
  database (read from the same places, the way Go reads it). Go checks each
  module it downloads against the public database, which knows only public
  modules; without that check, any module could be private
- modules matching the plugin's own *Extra private Go modules* setting
  (same comma-separated globs, e.g. `github.com/mycorp/*,*.corp.example`)
- names that can't be public: no dot in the first part (`mytool/cmd`), an
  IP address, or a private-network host (`.local`, `.lan`, `.internal`,
  `.corp`, `.home`, `.intranet`, `.private`, `.localdomain`)

The same rule covers the programs in `~/go/bin` that the OSV.dev package
check looks up. Rust needs no filter: only crates from the public crates.io
registry are read. Each affected program is one row in
the Dev tab with the number of known vulnerabilities, the worst severity and
the version of each library that fixes them. A Go advisory and its GitHub
twin count once. RustSec "unmaintained crate" notices are left out. Go's own
advisories have no severity, so it comes from the GitHub twin or the CVE's
CVSS score. Results are cached for 6 hours, and what each file contains is
cached until the file changes.

Go programs built before Go 1.18 don't record their libraries in a form that
can be read, so they can't be checked. Instead of being skipped silently,
they are named in a note under the Dev tab list, along with how many
private Go modules were held back.

These are upper bounds: a library can be in a program without the vulnerable
part of it being built in. For Go programs, Sentry uses
[govulncheck](https://go.dev/doc/tutorial/govulncheck) when it's installed
(`go install golang.org/x/vuln/cmd/govulncheck@latest`). Go leaves out code
a program never uses, and govulncheck checks whether each advisory's
vulnerable functions made it in. Advisories whose code isn't there are left
out, and the note under the Dev tab list says how many. govulncheck downloads
the public Go vulnerability database and fetches advisories by ID; it doesn't
send your module names anywhere. When it can't read a program's Go version
(for example a build stamped `go1.26.1-X:nodwarf5`), that program's standard
library advisories are kept. Turn it off with *Use govulncheck*.

## Reachable services (Host tab)

Every listening socket is traced to the service or app that owns it, using
the cgroup the kernel records for it, so no root is needed. Each service that
other machines can reach is listed with systemd's own sandboxing score
(`systemd-analyze security`, 0 = locked down … 10 = almost no sandboxing).
Sockets only this computer or its containers and VMs can reach are counted
but not listed. A barely sandboxed service open to the network with no
firewall is a warning; behind a firewall it's a note. Discovery traffic that
desktops use on purpose (mDNS, LLMNR, DHCP, SSDP) is grouped in one note.

## AUR build scripts (also in the Host tab)

The July 2025 AUR malware hid in build scripts that downloaded and ran a
script. For each AUR / foreign package this reads, locally:

- the install script pacman ran as root, from pacman's own database, and
- the PKGBUILD and `.install` files your AUR helper kept (yay, paru,
  pikaur or aurutils cache; the cached copy can be newer than what is
  installed).

It warns about a download piped into a shell or script interpreter, base64 decoding or `eval` of
a command's output, paste sites or Discord as download sources, downloads from
a bare IP address, inline Python/Perl network code, and any download, npm or
pip install in a root install script. A download during the build, outside the
checksummed sources, or an npm or pip package installed by name, is a note. Nothing is sent to the AUR, so your package list stays on
your machine. It's a pattern check: it catches common tricks, not every one.

## Package file integrity (weekly, needs root once)

Checks every installed file against what its package recorded
(`pacman -Qkk`): a changed program, library, PAM or boot file is a warning.
Edited config files, `/var`, modification-time-only differences and the
Java links `archlinux-java` switches are ignored. Permission changes and
missing files are notes. If pacman can't finish the check, the Host tab says
nothing was checked.

Reading every file needs root, so this runs as a weekly systemd timer, which
you set up once:

```
sudo ~/.config/omarchy/plugins/cyber.sentry/integrity-install
sudo ~/.config/omarchy/plugins/cyber.sentry/integrity-install --uninstall   # to remove
```

The installer copies the check to `/usr/local/lib/cyber-sentry/`, owned by
root, so the timer never runs a file from your home folder (anything running
as you could change that file and so gain root). The service has no network
access and a read-only view of the system apart from `/var/lib/cyber-sentry`,
where it writes its result. The panel only reads that file, and ignores it
unless root owns it. The Host tab shows the setup command until it is
installed, and warns if the last result is more than 10 days old. Limit:
pacman's own database is the reference, and malware that already has root
can change that too.

## Package list export (CycloneDX)

**Export package list** at the top of the Host tab saves every installed
package as a CycloneDX 1.6 file (a software bill of materials):
`~/cyber-sentry-packages-YYYY-MM-DD.cdx.json`. Scanners and tools such as
Grype, Trivy and Dependency-Track can read it. Each package has its version,
architecture, licenses, homepage and a `pkg:alpm/arch/...` purl, and AUR /
foreign packages are marked. The Arch advisories that affect you right now
are included as `vulnerabilities`, linked to their packages. The file
contains your package list and is saved readable only by you. From a
terminal: `~/.config/omarchy/plugins/cyber.sentry/sbom-export [--out FILE]`.

## Containers tab (Trivy image scan)

If [Trivy](https://github.com/aquasecurity/trivy) is installed alongside
Docker or Podman, a **Containers** tab scans your local container images for
High/Critical vulnerabilities — the same kind of coverage the Dev tab gives
your pip/npm/cargo/go packages, but for what's actually sitting in your local
image cache. Up to 5 images are scanned per refresh (newest/most-recently-tagged
first), each capped at 60 seconds, so a slow first-time Trivy DB download
can't stall the bar's refresh cycle. Both Trivy and the container runtime are
independently optional — the tab reports "Trivy isn't installed" or "no
images to scan" rather than erroring when either is missing.

Images are read only from the local Docker, Podman and containerd stores.
Trivy's own default is to ask a registry (Docker Hub unless the name says
otherwise) about an image it can't open locally, which would send the name of
a private image, so that is turned off, as are its usage data and version
check. Trivy still downloads its vulnerability database.

## Exposure trend

A small sparkline in the panel header tracks the affected-package badge count
over time, so you can see at a glance whether your exposure is trending up or
down rather than only seeing a single point-in-time snapshot. It appears once
enough history has been recorded (a couple of refresh cycles) and can be
turned off in settings.

## Search

A search box sits above the tabs and filters whichever tab is active by
substring match against its CVE/GHSA id, package name, vendor/product,
description, and (on the Dev tab) ecosystem — including the AUR tab's plain
package list. Tab counts update to reflect the filtered results, and each
tab's usual empty-state message is replaced with "No matches for ..." while
a search is active, so it's never confused with the underlying feed
actually being clear. Typing in the box doesn't trigger the `r`/`p`/number
shortcuts below; press `Esc` once to clear and unfocus it, again to close
the panel.

## Malicious packages

OSV.dev also lists packages that are malware rather than merely buggy: OpenSSF's
malicious-packages feed (ids starting `MAL-`) and GitHub malware advisories
(tagged CWE-506, "embedded malicious code"). If one of your global
pip/npm/cargo/go packages matches, its Dev tab row is labelled **MALICIOUS**,
a red banner names it with the advisory ids, it counts toward the bar badge
regardless of your severity threshold, and you get one urgent notification per
package. Remove the package and rotate any credentials it could have read.

## CISA triage (SSVC)

The CVE detail view shows CISA's triage decision when CISA has assessed the
CVE: whether it is being exploited (none / poc / active), whether attacks can
be automated, and whether the impact is partial or total, with a plain reading
such as "attacks are happening now: patch immediately". It comes from the
CISA-ADP (Vulnrichment) data inside the same cve.org record the detail view
already downloads, so it costs no extra request. It is also included by
**Copy report**.

## Composite risk badge

A small **HIGH RISK** / **CRITICAL RISK** badge appears next to the
severity label — but only for rows where it's genuinely warranted, so it
never clutters the common case. It blends four signals a user would
otherwise have to mentally combine: CISA KEV membership, the ransomware
flag, whether a public exploit is on file, and the EPSS exploit-probability
score. Hover it for the specific reasons (e.g. "actively exploited in the
wild (CISA KEV) · used in ransomware campaigns"). Any single strong signal
(KEV, or a very high EPSS score) can reach HIGH on its own; two or more
together typically push into CRITICAL.

## Exploit tag: the strongest evidence, once

Several sources say much the same thing: a bug can be in CISA KEV, have a
Metasploit module, an ExploitDB entry and a nuclei template all at once. Each
row shows a single tag for the **strongest** one:

| Tag | Meaning |
|---|---|
| **EXPLOITED** | Its CVE is in CISA KEV: attacks are happening now. Shown on System, Recent and Dev rows; the Exploited tab already says this |
| **METASPLOIT** | A Metasploit exploit module rated great or excellent: point-and-click reliable |
| **EXPLOIT** | Any other public exploit (a lower-rated Metasploit module, or ExploitDB) |
| **SCANNABLE** | A nuclei template exists, so attackers can sweep the internet for it (orange) |

The CVE detail view names the module or exploit. The risk badge counts only
the strongest kind of exploit evidence, so one bug listed in three places
doesn't triple its score; a KEV match on any row now counts as KEV.

## CVE watchlist

Click the star next to any Arch/KEV/NVD/Dev row to pin it. Watchlisted CVEs
always show in their tab regardless of your severity threshold, so you can
track something you care about (a package you run in production, say)
without lowering the threshold for everything else.

## Snooze / dismiss

Click the **✕** next to any row to dismiss it — for a CVE you've assessed
and don't need to see again. Unlike the watchlist, dismissal is unconditional:
a dismissed CVE disappears from every tab it could appear in, not just
below a threshold, and it beats a watchlist pin if a CVE is somehow both.
Since a dismissed row is gone from the UI, there's no per-item undo — a
"N dismissed · Clear" control appears near the refresh button whenever
anything is dismissed, to bring everything back at once.

## Weekly digest

A single periodic desktop notification summarizing current counts (affected
packages, exploited CVEs, recent CVEs), independent of the per-item
notifications above. Defaults to every 7 days; configurable or can be turned
off entirely.

## Do-not-disturb

An optional overnight (or any custom window) quiet period during which
desktop notification popups are suppressed. The badge, panel data, and
"seen" bookkeeping keep working normally — only the OS popup is held back,
and nothing floods in once the window ends.

## CLI companion

`cyber-sentry-status`, included in the plugin directory, prints the same
data as the panel to a terminal — useful over SSH or in scripts, without
opening the bar panel. Put it on your `PATH`:

```
ln -s ~/.config/omarchy/plugins/cyber.sentry/cyber-sentry-status ~/.local/bin/cyber-sentry
cyber-sentry
```

## Install

```
omarchy plugin add https://github.com/SiWestworth/omarchy-cyber-sentry.git --enable
```

Reload the shell (`Ctrl+Shift+R` in Hyprland) and the shield icon appears in your bar.

Alternatively, clone or copy this repo's contents directly into
`~/.config/omarchy/plugins/cyber.sentry` and run
`omarchy plugin enable cyber.sentry right`.

## Update

```
omarchy plugin update cyber.sentry
```

Pulls the latest commit from this repo and reloads the plugin. This only
works if you installed with `omarchy plugin add` (git-managed); if you
instead cloned or copied the repo manually, `git pull` inside
`~/.config/omarchy/plugins/cyber.sentry` yourself. Omitting the plugin id
(`omarchy plugin update`) updates every git-managed plugin you have
installed, not just this one.

## Uninstall

```
omarchy plugin remove cyber.sentry
```

This disables the widget and removes the plugin folder. It does not delete
your saved settings or notification history under
`~/.local/state/omarchy/settings/` — remove those manually if you want a
completely clean uninstall.

## How it works

- **Every 30 minutes** (configurable) the fetch scripts run. They are plain Bash — no Python, no Node, no network dependencies beyond `curl` and `jq`.
- The correlation logic runs in the bash script itself, not in QML or JavaScript. This keeps the panel lightweight and the logic auditable.
- `vercmp` (from `pacman`) handles Arch's epoch and pkgrel conventions correctly.
- The panel renders rows sorted by severity (highest first) in the System and Dev tabs, by date added (newest first) in the Exploited/Recent/Alerts tabs, and alphabetically (AUR and Flatpak entries mixed together) in the Foreign tab.

## What leaves your machine

Most checks download a whole public list and compare it here, which tells the
server nothing about your machine. These are the only requests that carry
anything else. All go over HTTPS.

| Sent | To | When |
| ---|---|---|
| Names and versions of pip, npm, cargo and Go packages, and of the Go modules and Rust crates built into your programs, only where a public origin is confirmed, unless you change the privacy settings (see the Dev tab sections) | OSV.dev | Each Dev tab check |
| IDs of the advisories found, and of their aliases | OSV.dev | After a match |
| IDs of CVEs that concern your installed packages (never the package names) | cve.org, then OSV.dev and NVD if needed | To see whether your version is already fixed; answers are kept for 7 days |
| The CVE ID you click | cve.org | When you open its details |
| Every CVE ID in the Arch tracker and CISA KEV, not just yours | FIRST.org (EPSS) | Each refresh |
| Your VulnCheck token, if you set one | VulnCheck | Daily |

Arch, AUR, Flatpak and extension names, file paths and container image names
are never sent. If installed, `fwupd`, Trivy and `govulncheck` download their
own databases.

## When a check fails

If the Arch, KEV, NVD, GHSA, NCSC-NL or OSV check can't reach its source, saved data
less than 24 hours old is shown and marked **stale**. With no recent saved data,
the source shows **error** and the summary says it was not checked. A dev scan
that missed some packages shows **partial**.

## Settings

Open the Omarchy settings UI and configure these under the **Cyber Sentry** section:

| Setting | Default | What it does |
|---|---|---|
| Poll interval (minutes) | 30 | How often feeds are re-fetched |
| Lowest severity shown | Medium | Threshold for badge count and notifications |
| Watch Arch advisories | on | Toggle the Arch Security Tracker feed |
| Watch KEV catalog | on | Toggle the CISA KEV feed |
| Watch NVD recent CVEs | on | Toggle the NVD recent-CVE feed |
| Watch NCSC-NL alerts | on | Toggle the vendor-advisory feed |
| Show EPSS scores | on | Toggle exploit-probability scores on CVE-bearing rows |
| Check ExploitDB | on | Toggle the public-exploit lookup |
| Check Metasploit and nuclei | on | Toggle the Metasploit/nuclei exploit indexes |
| Use ENISA's EU Vulnerability Database | on | Mark CVEs EUVD lists as exploited |
| VulnCheck API token | (empty) | Optional free token; adds VulnCheck's exploited list. Stored in the plugin settings file, and given to curl on stdin, never on a command line |
| Scan dev packages (OSV.dev) | on | Toggle the pip/npm/cargo/go global-package scan |
| Merge GHSA into Recent | on | Toggle GitHub Security Advisories in the Recent tab |
| Check kernel reboot (needrestart) | on | Toggle the kernel-update-needs-reboot check |
| Scan container images (Trivy) | on | Toggle the Containers tab image scan |
| Notify on affected | on | Desktop notification when a new advisory affects an installed package |
| Notify on KEV | on | Desktop notification when a new KEV entry is added |
| Notify on NVD | off | Desktop notification on new High/Critical NVD CVEs |
| Notify on alerts | off | Desktop notification on new vendor advisories |
| Cooldown (minutes) | 60 | An item notifies once; it only re-notifies if it drops out of the feed for at least this long and then returns |
| Max list rows | 50 | Rows per tab (scroll if more) |
| Show badge | on | Show the red affected-count badge on the bar icon |
| Include KEV in badge | off | Whether the badge count also includes KEV entries |
| KEV recent window (days) | 90 | How far back the KEV tab looks |
| KEV: installed only | off | KEV tab shows only entries matching installed packages |
| Show trend sparkline | on | Toggle the exposure-history sparkline |
| Send digest notifications | on | Toggle the periodic summary notification |
| Digest interval (days) | 7 | Days between digest notifications |
| Enable do-not-disturb | off | Toggle the quiet-hours notification schedule |
| Do-not-disturb start | 22:00 | Quiet period start time (HH:MM) |
| Do-not-disturb end | 07:00 | Quiet period end time (HH:MM) |
| Check this machine's setup | on | Toggle the Host tab checks |
| Flag end-of-life software | on | Toggle the endoflife.date check |
| Check extensions | on | Toggle the editor and browser extension checks |
| Check AUR build scripts | on | Toggle the AUR build/install script check |
| Check Go and Rust programs | on | Toggle the built-in library check for Go/Rust programs |
| Never send private package names | on | Leave private Go modules and non-public pip/npm/cargo packages out of the OSV.dev checks (see above) |
| Also send packages whose public origin can't be confirmed | off | Check npm and pip global packages, and the modules of Go programs not installed with `go install module@version`, on OSV.dev even though where they came from isn't recorded (see above) |
| Extra private Go modules | (empty) | GOPRIVATE-style globs for modules to keep private |
| Use govulncheck | on | When govulncheck is installed, leave out Go advisories whose code isn't built into the program |
| List reachable services | on | Toggle the reachable-services list with sandbox scores |
| Show package file integrity | on | Show the weekly integrity result (set up with `integrity-install`) |

## Keyboard shortcuts (while panel is open)

| Key | Action |
| ---|---|
| `r` | Force refresh |
| `p` | Pause / resume the scheduler |
| `1` | Switch to System tab |
| `2` | Switch to Exploited tab |
| `3` | Switch to Recent (NVD) tab |
| `4` | Switch to Alerts tab |
| `5` | Switch to Foreign (AUR/Flatpak) tab |
| `6` | Switch to Dev tab |
| `7` | Switch to Containers tab |
| `8` | Switch to Host tab |
| `q` | Close CVE detail overlay (if open) |
| `o` | Open the panel in a window, or put it back in the bar |
| `Esc` | Close the panel (or the window) |

### Pop-out window

The window button in the panel header, next to the pause switch (or `o`), moves the panel out of the bar popup
into a normal window, which your compositor tiles and resizes like any other.
The tab lists grow to fill the window. Use the same button, `Esc`, or your
close-window key to put it back; clicking the bar icon while the window is
open brings the panel back into the bar popup.

## Notification state

Notification history is persisted at `~/.local/state/omarchy/settings/cyber-sentry-state.json` so that a shell reload doesn't re-fire alerts for items already seen.

## Requirements

- `pacman` (Arch Linux)
- `jq` (JSON processing)
- `curl` (feed fetching)
- A Nerd Font (for the shield and status glyphs on the bar)
- Optional, for the Dev tab: `pip`, `npm`, `cargo`, and/or `go` — each is
  independently optional; the Dev tab just scans whichever are present
- Optional, for the Foreign tab: `flatpak` — skipped gracefully if absent
- Optional, for the Containers tab: [`trivy`](https://github.com/aquasecurity/trivy) plus Docker or Podman — skipped gracefully if either is absent
- Optional, for the Dev tab: [`govulncheck`](https://go.dev/doc/tutorial/govulncheck) — leaves out Go advisories whose code isn't built into the program
- Omarchy with Qt 6.12 or later (Omarchy 4.6) is supported; the bar can be horizontal or vertical

## Testing

```
cd tests && ./run-tests.sh
```

Runs unit tests for every fetch script and the `SentryModel.js` data layer
against fixtures and a mocked `pacman`, plus live checks against `cve.org`,
EPSS, and ExploitDB when reachable.

## License

MIT
