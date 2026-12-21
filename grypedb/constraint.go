package grypedb

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/git-pkgs/vers"
	"github.com/git-pkgs/vulns"
)

type affectedBlob struct {
	Ranges []struct {
		Version struct {
			Constraint string `json:"constraint"`
		} `json:"version"`
	} `json:"ranges"`
}

type term struct {
	op, version string
}

var termPattern = regexp.MustCompile(`(<=|>=|!=|<|>|=)\s*([^\s,]+)`)

// parseConstraint splits a grype constraint such as "< 1.2 || >= 2.0, < 2.3"
// into OR-ed groups of AND-ed terms. ok is false when any part of it is not an
// operator followed by a version, which includes the empty constraint.
func parseConstraint(c string) (groups [][]term, ok bool) {
	for alt := range strings.SplitSeq(c, "||") {
		if strings.Trim(termPattern.ReplaceAllString(alt, ""), ", \t") != "" {
			return nil, false
		}
		var group []term
		for _, m := range termPattern.FindAllStringSubmatch(alt, -1) {
			group = append(group, term{op: m[1], version: m[2]})
		}
		if len(group) == 0 {
			return nil, false
		}
		groups = append(groups, group)
	}
	return groups, true
}

// affectedPackage is the version data of one affected_package_handles row.
type affectedPackage struct {
	groups [][]term
	// unbounded is set when the row has a range that can't be evaluated, so no
	// version can be ruled out.
	unbounded bool
}

func parseAffectedPackage(blob string) affectedPackage {
	var b affectedBlob
	if err := json.Unmarshal([]byte(blob), &b); err != nil || len(b.Ranges) == 0 {
		return affectedPackage{unbounded: true}
	}
	var a affectedPackage
	for _, r := range b.Ranges {
		groups, ok := parseConstraint(r.Version.Constraint)
		if !ok {
			a.unbounded = true
			continue
		}
		a.groups = append(a.groups, groups...)
	}
	return a
}

func (a affectedPackage) affects(version, scheme string) bool {
	if version == "" || a.unbounded {
		return true
	}
	for _, group := range a.groups {
		if groupMatches(group, version, scheme) {
			return true
		}
	}
	return false
}

func groupMatches(group []term, version, scheme string) bool {
	for _, t := range group {
		if !t.matches(version, scheme) {
			return false
		}
	}
	return true
}

func (t term) matches(version, scheme string) bool {
	bound := t.version
	switch scheme {
	case "rpm":
		// Like grype, compare without the epoch when the package version has none.
		if _, rest, found := strings.Cut(bound, ":"); found && !strings.Contains(version, ":") {
			bound = rest
		}
	case "golang":
		// The DB stores Go versions without the "v", and vers orders a bare
		// version below every prefixed one.
		version = strings.TrimPrefix(version, "v")
		bound = strings.TrimPrefix(bound, "v")
	case "bitnami":
		// Like grype, compare without the revision or prerelease: a revision
		// rebuilds the same upstream source.
		version, _, _ = strings.Cut(version, "-")
		bound, _, _ = strings.Cut(bound, "-")
	}
	c := vers.CompareWithScheme(version, bound, scheme)
	switch t.op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	case "!=":
		return c != 0
	default:
		return c == 0
	}
}

// addTo appends the row's constraints to an Affected entry. An exclusive lower
// bound becomes an inclusive "introduced" event, as OSV events can't express it.
// An unbounded row becomes a range over every version, matching affects.
func (a affectedPackage) addTo(affected *vulns.Affected) {
	if a.unbounded {
		affected.Ranges = append(affected.Ranges, vulns.Range{
			Type:   "ECOSYSTEM",
			Events: []vulns.Event{{Introduced: "0"}},
		})
	}
	for _, group := range a.groups {
		if len(group) == 1 && group[0].op == "=" {
			affected.Versions = append(affected.Versions, group[0].version)
			continue
		}
		introduced := vulns.Event{Introduced: "0"}
		var upper *vulns.Event
		for _, t := range group {
			switch t.op {
			case ">", ">=":
				introduced.Introduced = t.version
			case "<":
				upper = &vulns.Event{Fixed: t.version}
			case "<=":
				upper = &vulns.Event{LastAffected: t.version}
			}
		}
		events := []vulns.Event{introduced}
		if upper != nil {
			events = append(events, *upper)
		}
		affected.Ranges = append(affected.Ranges, vulns.Range{Type: "ECOSYSTEM", Events: events})
	}
}
