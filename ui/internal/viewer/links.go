package viewer

import (
	"fmt"
	"regexp"
	"strings"
)

// The GUI only opens links it builds itself from validated values, never a
// URL taken from the data, so a crafted process name or command line
// cannot make it open an arbitrary site.

var (
	sha256Re    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	techniqueRe = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// VirusTotalURL returns the VirusTotal page for a SHA-256 hash.
func VirusTotalURL(hash string) (string, error) {
	if !sha256Re.MatchString(hash) {
		return "", fmt.Errorf("not a SHA-256 hash: %q", hash)
	}
	return "https://www.virustotal.com/gui/file/" + strings.ToLower(hash), nil
}

// AttackURL returns the MITRE ATT&CK page for a technique ID such as
// T1059.001 (sub-techniques use a slash in the URL path).
func AttackURL(id string) (string, error) {
	if !techniqueRe.MatchString(id) {
		return "", fmt.Errorf("not an ATT&CK technique ID: %q", id)
	}
	return "https://attack.mitre.org/techniques/" + strings.Replace(id, ".", "/", 1) + "/", nil
}
