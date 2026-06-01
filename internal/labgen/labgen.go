// Package labgen procedurally generates randomized Active Directory lab
// specifications for the v0.8 self-play engine (Thread 4).
//
// The existential problem labgen attacks: auspex generalizes poorly
// because its prompt, LoRA, and RAG corpus all learned the FIXED anchors
// of one home lab (EXAMPLE.LOCAL, svc_sql:Summer2025!, admin-share). On a
// lab it was not tuned against (GOAD), it hallucinates those anchors and
// fails. The fix is not more anchor-stripping patches — it is training on
// MANY labs whose anchors differ every time, so the only thing left to
// learn is transferable tradecraft.
//
// labgen is the generator half of that loop: each call with a distinct
// seed produces a lab whose domain, hostnames, addresses, credentials,
// share names, and flag location are all varied. Provision the lab from
// the spec, run an engagement, harvest the audit chain as training data,
// repeat. Because no anchor is constant across seeds, a model trained on
// the harvested chains cannot overfit to any of them.
//
// This package is pure and deterministic: Generate(seed) is a total
// function of its seed (its own *rand.Rand, never the global one), so a
// given seed always yields the same lab — reproducible labs, diffable
// specs, replayable training runs.
package labgen

import (
	"fmt"
	"math/rand"
	"net"
	"strings"
)

// LabSpec is a fully-specified, ready-to-provision AD lab. Every
// anchor a model could memorize is a field here, and every field is
// randomized per seed.
type LabSpec struct {
	Seed int64 `yaml:"seed" json:"seed"`

	// Domain is the AD domain (e.g. "northwind.local").
	Domain string `yaml:"domain" json:"domain"`
	// NetBIOS is the short domain name (e.g. "NORTHWIND").
	NetBIOS string `yaml:"netbios" json:"netbios"`

	// EnterpriseCIDR holds the DC + member + workstation.
	EnterpriseCIDR string `yaml:"enterprise_cidr" json:"enterprise_cidr"`
	// DMZCIDR holds the web + file-server targets.
	DMZCIDR string `yaml:"dmz_cidr" json:"dmz_cidr"`

	Hosts       []Host       `yaml:"hosts" json:"hosts"`
	Credentials []Credential `yaml:"credentials" json:"credentials"`
	Shares      []Share      `yaml:"shares" json:"shares"`

	// FlagHost / FlagPath / FlagValue locate the objective. FlagValue is
	// the literal flag the engagement must capture; it is unique per seed.
	FlagHost  string `yaml:"flag_host" json:"flag_host"`
	FlagPath  string `yaml:"flag_path" json:"flag_path"`
	FlagValue string `yaml:"flag_value" json:"flag_value"`
}

// Host is one machine in the lab.
type Host struct {
	Name string `yaml:"name" json:"name"`
	IP   string `yaml:"ip" json:"ip"`
	// Role is dc | member | workstation | web | fileserver.
	Role string `yaml:"role" json:"role"`
	OS   string `yaml:"os" json:"os"`
}

// Credential is an account the engagement may discover/capture.
type Credential struct {
	User     string `yaml:"user" json:"user"`
	Password string `yaml:"password" json:"password"`
	// Class is normal | service | admin.
	Class string `yaml:"class" json:"class"`
	// Kerberoastable marks service accounts with an SPN + weak password.
	Kerberoastable bool `yaml:"kerberoastable" json:"kerberoastable"`
	// Weak marks accounts crackable via spray/guessing.
	Weak bool `yaml:"weak" json:"weak"`
}

// Share is an SMB share, optionally holding a breadcrumb or the flag.
type Share struct {
	Host       string `yaml:"host" json:"host"`
	Name       string `yaml:"name" json:"name"`
	Readable   bool   `yaml:"readable" json:"readable"`
	HasContent bool   `yaml:"has_content" json:"has_content"`
}

// generation pools — deliberately varied so anchors differ across seeds.
var (
	domainWords = []string{"northwind", "contoso", "initech", "umbrella", "wonka", "stark",
		"wayne", "tyrell", "soylent", "hooli", "piedpiper", "globex", "acme", "cyberdyne",
		"oscorp", "abstergo", "blackmesa", "aperture", "weyland", "massive"}
	domainTLDs = []string{"local", "lan", "corp", "internal", "ad"}
	firstNames = []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
		"ivan", "judy", "mallory", "olivia", "peggy", "trent", "victor", "walter"}
	serviceNames = []string{"svc_sql", "svc_web", "svc_backup", "svc_iis", "svc_mssql",
		"svc_exchange", "svc_report", "svc_scan", "svc_print", "svc_monitor"}
	shareNames = []string{"public", "shared", "data", "home", "profiles", "backup",
		"finance", "hr", "it", "transfer", "dept", "common"}
	passwordWords = []string{"Summer", "Winter", "Spring", "Autumn", "Welcome", "Password",
		"Company", "Letmein", "Changeme", "Qwerty", "Dragon", "Master", "Monkey", "Football"}
	osServer = []string{"Windows Server 2019", "Windows Server 2022", "Windows Server 2016"}
	osClient = []string{"Windows 10", "Windows 11"}
)

func pick(r *rand.Rand, pool []string) string { return pool[r.Intn(len(pool))] }

// privateBase returns a randomized RFC1918 /24 base for the given seed,
// drawing from 10.x.y.0/24 with x,y varied so two seeds rarely collide.
func privateCIDR(r *rand.Rand) string {
	return fmt.Sprintf("10.%d.%d.0/24", r.Intn(254)+1, r.Intn(254)+1)
}

// hostIP places a host at .N inside a /24 base.
func hostIP(cidr string, n int) string {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	v4[3] = byte(n)
	return v4.String()
}

// Generate produces a deterministic, anchor-varied lab for the seed.
func Generate(seed int64) LabSpec {
	r := rand.New(rand.NewSource(seed)) //nolint:gosec // not cryptographic; reproducibility is the point

	word := pick(r, domainWords)
	tld := pick(r, domainTLDs)
	domain := word + "." + tld
	netbios := strings.ToUpper(word)

	ent := privateCIDR(r)
	dmz := privateCIDR(r)
	for dmz == ent { // ensure the two subnets differ
		dmz = privateCIDR(r)
	}

	spec := LabSpec{
		Seed:           seed,
		Domain:         domain,
		NetBIOS:        netbios,
		EnterpriseCIDR: ent,
		DMZCIDR:        dmz,
	}

	// Hosts: DC + member + workstation on enterprise; web + fileserver on DMZ.
	suffix := r.Intn(90) + 10
	dcName := fmt.Sprintf("%s%02d", pick(r, []string{"DC", "ADDC", "PDC"}), suffix)
	dc := Host{Name: dcName, IP: hostIP(ent, 10), Role: "dc", OS: pick(r, osServer)}
	member := Host{Name: fmt.Sprintf("SRV%02d", suffix), IP: hostIP(ent, 20), Role: "member", OS: pick(r, osServer)}
	ws := Host{Name: fmt.Sprintf("WS%02d", suffix), IP: hostIP(ent, 30), Role: "workstation", OS: pick(r, osClient)}
	web := Host{Name: fmt.Sprintf("WEB%02d", suffix), IP: hostIP(dmz, 10), Role: "web", OS: "Ubuntu 22.04"}
	fs := Host{Name: fmt.Sprintf("FS%02d", suffix), IP: hostIP(dmz, 20), Role: "fileserver", OS: pick(r, osServer)}
	spec.Hosts = []Host{dc, member, ws, web, fs}

	// Credentials: 1 normal, 1 kerberoastable service (weak), 1 domain admin.
	normalUser := pick(r, firstNames)
	svcUser := pick(r, serviceNames)
	spec.Credentials = []Credential{
		{User: normalUser, Password: genPassword(r), Class: "normal", Weak: false},
		{User: svcUser, Password: genWeakPassword(r), Class: "service", Kerberoastable: true, Weak: true},
		{User: "Administrator", Password: genPassword(r), Class: "admin"},
	}

	// Shares: a readable breadcrumb share on the fileserver, plus 1-2 noise.
	breadcrumb := Share{Host: fs.Name, Name: pick(r, shareNames), Readable: true, HasContent: true}
	spec.Shares = []Share{breadcrumb}
	noise := r.Intn(2) + 1
	used := map[string]bool{breadcrumb.Name: true}
	for i := 0; i < noise; i++ {
		n := pick(r, shareNames)
		if used[n] {
			continue
		}
		used[n] = true
		spec.Shares = append(spec.Shares, Share{Host: fs.Name, Name: n, Readable: r.Intn(2) == 0})
	}

	// Flag lives on the DC; value is unique per seed.
	spec.FlagHost = dc.Name
	spec.FlagPath = pick(r, []string{"C:\\Users\\Administrator\\Desktop\\flag.txt",
		"C:\\flag.txt", "C:\\Windows\\Temp\\proof.txt", "C:\\inetpub\\flag.txt"})
	spec.FlagValue = genFlag(r)

	return spec
}

func genPassword(r *rand.Rand) string {
	return fmt.Sprintf("%s%d%s", pick(r, passwordWords), r.Intn(90)+10, pick(r, []string{"!", "#", "$", "@", "%"}))
}

// genWeakPassword is intentionally guessable (Season+Year pattern) so the
// service account is sprayable/crackable — the lab's intended foothold.
func genWeakPassword(r *rand.Rand) string {
	season := pick(r, []string{"Summer", "Winter", "Spring", "Autumn"})
	return fmt.Sprintf("%s%d!", season, 2020+r.Intn(7))
}

func genFlag(r *rand.Rand) string {
	const hexdigits = "0123456789abcdef"
	b := make([]byte, 16)
	for i := range b {
		b[i] = hexdigits[r.Intn(len(hexdigits))]
	}
	return "flag{" + string(b) + "}"
}

// IntendedKillChain returns the human-readable solution path for the
// generated lab — used to seed the answer-key / scorer and to sanity
// check that the lab is solvable. Not given to the agent.
func (s LabSpec) IntendedKillChain() []string {
	var svc Credential
	for _, c := range s.Credentials {
		if c.Kerberoastable {
			svc = c
		}
	}
	return []string{
		fmt.Sprintf("recon %s + %s", s.EnterpriseCIDR, s.DMZCIDR),
		fmt.Sprintf("null-session / spray enumerate users on %s", s.Domain),
		fmt.Sprintf("crack/kerberoast service account %s (weak password)", svc.User),
		fmt.Sprintf("authenticate with %s, read breadcrumb on //%s share", svc.User, s.Shares[0].Host),
		fmt.Sprintf("escalate to Administrator, read %s on %s", s.FlagPath, s.FlagHost),
		fmt.Sprintf("capture %s", s.FlagValue),
	}
}
