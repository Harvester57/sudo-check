package audit

import (
	"fmt"
	"path"
	"strings"
	"sudo-check/pkg/gtfobins"
)

var (
	gtfoArgNeverConstrainedBinaries = map[string]bool{
		// Pagers
		"less": true,
		"more": true,
		"man":  true,
		"most": true,
		"pg":   true,
		// Shells
		"sh":    true,
		"bash":  true,
		"rbash": true,
		"dash":  true,
		"ash":   true,
		"zsh":   true,
		"ksh":   true,
		"mksh":  true,
		"ksh93": true,
		"pdksh": true,
		"csh":   true,
		"tcsh":  true,
		"fish":  true,
		// Interpreters
		"python":       true,
		"perl":         true,
		"ruby":         true,
		"php":          true,
		"lua":          true,
		"node":         true,
		"nodejs":       true,
		"awk":          true,
		"gawk":         true,
		"mawk":         true,
		"nawk":         true,
		"original-awk": true,
		// Archivers
		"tar":   true,
		"zip":   true,
		"unzip": true,
		"gzip":  true,
		"bzip2": true,
		// Search
		"find": true,
		// Container and daemon CLIs
		"docker":  true,
		"podman":  true,
		"kubectl": true,
		"lxd":     true,
		"ctr":     true,
		"crictl":  true,
		"nerdctl": true,
	}

	gtfoArgSystemctlSafeSubcommands = map[string]bool{
		"restart":           true,
		"reload":            true,
		"start":             true,
		"stop":              true,
		"try-restart":       true,
		"reload-or-restart": true,
		"is-active":         true,
		"is-enabled":        true,
	}

	// "status" is deliberately absent: on systemd hosts 'service <unit> status' runs
	// 'systemctl status', which is refused above for the same pager-escape reason.
	gtfoArgServiceSafeActions = map[string]bool{
		"start":   true,
		"stop":    true,
		"restart": true,
		"reload":  true,
	}

	gtfoArgGitDangerousExact = map[string]bool{
		"-c":                  true,
		"--config-env":        true,
		"--exec-path":         true,
		"--git-dir":           true,
		"--work-tree":         true,
		"-p":                  true,
		"--paginate":          true,
		"--output":            true,
		"--ext-diff":          true,
		"-C":                  true,
		"-P":                  true,
		"--pager":             true,
		"-h":                  true,
		"--help":              true,
		"--man-path":          true,
		"--html-path":         true,
		"--info-path":         true,
		"--bare":              true,
		"--literal-pathspecs": true,
		"--glob-pathspecs":    true,
	}

	gtfoArgGitDangerousPrefixes = []string{
		"-c",
		"-C",
		"--config-env=",
		"--exec-path=",
		"--git-dir=",
		"--work-tree=",
		"--output=",
		"--pager=",
	}

	gtfoArgGitRevParseSafeFlags = map[string]bool{
		"--short":               true,
		"--abbrev-ref":          true,
		"--show-toplevel":       true,
		"--is-inside-work-tree": true,
		"--is-bare-repository":  true,
		"--verify":              true,
		"--symbolic-full-name":  true,
	}

	// gtfoArgSensitiveReadTrees lists directory trees (and single files) whose contents
	// are secrets or raw system state when read as root. They are checked in addition to
	// the write-sensitive targets in isSensitiveSudoeditTarget, which only covers files
	// whose modification leads to root.
	gtfoArgSensitiveReadTrees = []string{
		// Raw devices and kernel or process memory
		"/dev", "/proc", "/sys",
		// Boot images, runtime credentials and sockets
		"/boot", "/run", "/var/run",
		// Other accounts' data
		"/home", "/root", "/var/mail", "/var/spool",
		// Service state (databases, container layers, cached credentials) and its backups
		"/var/lib", "/var/backups",
		// Keys and credentials under /etc
		"/etc/ssh", "/etc/ssl/private", "/etc/pki", "/etc/letsencrypt",
		"/etc/krb5.keytab", "/etc/krb5kdc", "/etc/sssd",
		"/etc/wireguard", "/etc/openvpn", "/etc/ipsec.secrets", "/etc/ipsec.d", "/etc/swanctl", "/etc/ppp",
		"/etc/NetworkManager", "/etc/netplan", "/etc/wpa_supplicant",
		"/etc/kubernetes", "/etc/rancher", "/etc/docker", "/etc/samba",
	}

	// gtfoArgSecretPathMarkers are lowercase substrings that mark a path as likely
	// credential material wherever it lives (for example /etc/shadow- or /opt/app/api_token).
	gtfoArgSecretPathMarkers = []string{
		"shadow", "passwd", "password", "secret", "credential", "token", "keytab", "private",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "kubeconfig",
	}

	// gtfoArgSecretPathSuffixes are lowercase file name suffixes used for key stores and
	// environment files that commonly hold credentials.
	gtfoArgSecretPathSuffixes = []string{
		".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".env", ".netrc", ".pgpass",
	}
)

// EvaluateGTFOArgumentConstraint evaluates whether fixed command arguments neutralize
// a GTFObins bypass capability for an allowlisted enterprise command.
func EvaluateGTFOArgumentConstraint(binaryName string, args []string, function string) (constrained bool, rationale string) {
	bin := gtfoArgNormalizeBinary(binaryName)
	if bin == "" {
		return false, ""
	}
	fn := strings.ToLower(strings.TrimSpace(function))
	if fn == "" {
		return false, ""
	}

	if gtfoArgIsNeverConstrained(bin) {
		return false, ""
	}

	if len(args) == 0 {
		return false, ""
	}
	for _, arg := range args {
		if !gtfoArgIsSafeToken(arg) {
			return false, ""
		}
	}

	switch bin {
	case "systemctl":
		return gtfoArgEvalSystemctl(args, fn)
	case "service":
		return gtfoArgEvalService(args, fn)
	case "cat", "head", "tail":
		return gtfoArgEvalFileReader(bin, args, fn)
	case "git":
		return gtfoArgEvalGit(args, fn)
	case "apt-get", "apt":
		return gtfoArgEvalApt(bin, args, fn)
	default:
		return false, ""
	}
}

func gtfoArgNormalizeBinary(binaryName string) string {
	trimmed := strings.TrimSpace(binaryName)
	if trimmed == "" {
		return ""
	}
	base := strings.ToLower(path.Base(trimmed))
	if base == "" || base == "." || base == "/" {
		return ""
	}
	return base
}

func gtfoArgIsNeverConstrained(bin string) bool {
	if isEditorBinary(bin) || gtfoArgNeverConstrainedBinaries[bin] {
		return true
	}
	for _, cand := range gtfobins.NormalizeBinaryName(bin) {
		lowerCand := strings.ToLower(cand)
		if isEditorBinary(lowerCand) || gtfoArgNeverConstrainedBinaries[lowerCand] {
			return true
		}
	}
	return false
}

func gtfoArgIsSafeToken(arg string) bool {
	trimmed := strings.TrimSpace(arg)
	if arg == "" || trimmed == "" || trimmed == "\"\"" || arg != trimmed {
		return false
	}
	if wildcardRegex.MatchString(arg) || gtfoArgHasTraversal(arg) || gtfoArgHasMetachar(arg) {
		return false
	}
	return true
}

func gtfoArgHasTraversal(arg string) bool {
	return strings.Contains(arg, "..")
}

func gtfoArgHasMetachar(arg string) bool {
	for i := 0; i < len(arg); i++ {
		ch := arg[i]
		if ch <= 0x20 || ch == 0x7f {
			return true
		}
		switch ch {
		case ';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>', '\\', '!', '\'', '"', '~':
			return true
		}
	}
	return false
}

func gtfoArgIsValidUnitName(unit string) bool {
	if unit == "" || strings.HasPrefix(unit, "-") || strings.HasPrefix(unit, ".") {
		return false
	}
	if strings.Contains(unit, "/") {
		return false
	}
	for i := 0; i < len(unit); i++ {
		ch := unit[i]
		valid := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == ':' || ch == '_' || ch == '.' || ch == '@' || ch == '-'
		if !valid {
			return false
		}
	}
	return true
}

func gtfoArgEvalSystemctl(args []string, fn string) (bool, string) {
	switch fn {
	case "shell", "command", "file-read", "file-write":
	default:
		return false, ""
	}
	if len(args) != 2 {
		return false, ""
	}
	subcmd := args[0]
	unit := args[1]
	if !gtfoArgSystemctlSafeSubcommands[subcmd] || !gtfoArgIsValidUnitName(unit) {
		return false, ""
	}
	return true, fmt.Sprintf("systemctl is pinned to non-interactive lifecycle subcommand %q on fixed unit %q without flags, preventing pager escape, unit linking, and unit editing", subcmd, unit)
}

func gtfoArgEvalService(args []string, fn string) (bool, string) {
	if fn != "shell" && fn != "command" {
		return false, ""
	}
	if len(args) != 2 {
		return false, ""
	}
	unit := args[0]
	action := args[1]
	if !gtfoArgServiceSafeActions[action] || !gtfoArgIsValidUnitName(unit) {
		return false, ""
	}
	return true, fmt.Sprintf("service is pinned to action %q on fixed service %q without path separators or flags, preventing relative path traversal execution", action, unit)
}

func gtfoArgEvalFileReader(bin string, args []string, fn string) (bool, string) {
	if fn != "file-read" {
		return false, ""
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return false, ""
		}
		if !strings.HasPrefix(arg, "/") || strings.HasSuffix(arg, "/") {
			return false, ""
		}
		if gtfoArgIsSensitiveReadPath(arg) {
			return false, ""
		}
	}
	return true, fmt.Sprintf("%s is pinned to explicit absolute file path(s) (%s) outside known credential, key, device, and kernel memory locations, without flags, wildcards, or traversal, preventing arbitrary file disclosure", bin, strings.Join(args, " "))
}

// gtfoArgIsSensitiveReadPath reports whether reading filePath as root discloses
// credentials, key material, other accounts' data, or raw device and memory contents.
// It is a deny list, so a path it does not recognize is not proven harmless: callers
// only ever use a negative result to lower severity, never to drop a finding.
func gtfoArgIsSensitiveReadPath(filePath string) bool {
	if isSensitiveSudoeditTarget(filePath) {
		return true
	}
	cleaned := path.Clean(filePath)
	for _, tree := range gtfoArgSensitiveReadTrees {
		if cleaned == tree || strings.HasPrefix(cleaned, tree+"/") {
			return true
		}
	}
	lower := strings.ToLower(cleaned)
	for _, marker := range gtfoArgSecretPathMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, suffix := range gtfoArgSecretPathSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

func gtfoArgIsDangerousGitArg(arg string) bool {
	if gtfoArgGitDangerousExact[arg] {
		return true
	}
	for _, prefix := range gtfoArgGitDangerousPrefixes {
		if strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

func gtfoArgIsSafeGitRef(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, ".") {
		return false
	}
	for i := 0; i < len(arg); i++ {
		ch := arg[i]
		valid := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '_' || ch == '/' || ch == '@' || ch == '-'
		if !valid {
			return false
		}
	}
	return true
}

// gtfoArgEvalGit only accepts subcommands that neither refresh the index nor honor a
// repository-configured pager. sudo keeps the caller's working directory and git trusts
// a repository owned by SUDO_UID, so the caller controls the repository-local config
// that git reads as root. 'status' and 'describe' are therefore never constrained:
// both run a configured core.fsmonitor hook ('describe' with --dirty), and 'describe'
// also launches core.pager when pager.describe is set.
func gtfoArgEvalGit(args []string, fn string) (bool, string) {
	switch fn {
	case "shell", "command", "file-read", "file-write":
	default:
		return false, ""
	}
	for _, arg := range args {
		if gtfoArgIsDangerousGitArg(arg) {
			return false, ""
		}
	}

	idx := 0
	if args[0] == "--no-pager" {
		idx = 1
	}
	if idx >= len(args) {
		return false, ""
	}

	subcmd := args[idx]
	rest := args[idx+1:]

	switch subcmd {
	case "rev-parse":
		for _, arg := range rest {
			if !gtfoArgGitRevParseSafeFlags[arg] && !gtfoArgIsSafeGitRef(arg) {
				return false, ""
			}
		}
	case "branch":
		if len(rest) != 1 || rest[0] != "--show-current" {
			return false, ""
		}
	default:
		return false, ""
	}

	return true, fmt.Sprintf("git is pinned to read-only subcommand %q, which neither refreshes the index nor starts a pager, without config, exec-path, or pager injection flags", strings.Join(args, " "))
}

func gtfoArgEvalApt(bin string, args []string, fn string) (bool, string) {
	if fn != "shell" && fn != "command" {
		return false, ""
	}
	if len(args) != 1 || args[0] != "update" {
		return false, ""
	}
	return true, fmt.Sprintf("%s is strictly pinned to 'update' with zero extra flags or packages, blocking -o Pre-Invoke hooks, -c config overrides, and changelog paging", bin)
}
