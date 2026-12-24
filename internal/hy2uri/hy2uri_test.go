package hy2uri

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const pin = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

func parse(t *testing.T, s string) (Link, []string) {
	t.Helper()
	l, w, err := Parse(s)
	if err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return l, w
}

func TestRoundTrip(t *testing.T) {
	for _, l := range []Link{
		{Host: "vpn.example.com", Ports: "443"},
		{Name: "Сервер #1 / DE 🇩🇪", Auth: "fake-password", Host: "vpn.example.com", Ports: "443"},
		{Auth: "user:p@ss w/rd:x", Host: "2001:db8::5", Ports: "443,20000-50000", ObfsType: "salamander", ObfsPassword: "fake obfs&=?", SNI: "www.example.com", Insecure: true, PinSHA256: pin},
		{Auth: "fake-password", Host: "192.0.2.1", Ports: "20000-50000", ObfsType: "gecko", ObfsPassword: "fake-obfs", ECH: "AEX+DQBBfake"},
		{Auth: "fake-password", Host: "::ffff:192.0.2.1", Ports: "8443"},
	} {
		for _, s := range []string{l.String(), l.Compat()} {
			got, w := parse(t, s)
			if len(w) != 0 {
				t.Errorf("%s: warnings %v", s, w)
			}
			if !reflect.DeepEqual(got, l) {
				t.Errorf("%s:\n got %+v\nwant %+v", s, got, l)
			}
		}
	}
}

func TestFinalMaskRemoteHop(t *testing.T) {
	fm := `{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"443,2000-2100","interval":"6-10"}},{"type":"salamander","settings":{"password":"fake-password","packetSize":"600-1100"}}]}`
	link := "hy2://fake@vpn.example.com:443?fm=" + url.QueryEscape(fm)
	got, warnings := parse(t, link)
	if len(warnings) != 0 || got.Ports != "443,2000-2100" || got.MinHopInterval != "6s" || got.MaxHopInterval != "10s" ||
		got.ObfsType != "gecko" || got.MinPacketSize != 600 || got.MaxPacketSize != 1100 {
		t.Fatalf("import: %+v, %v", got, warnings)
	}
	got, warnings = parse(t, link+"&mport=443,8443&mportHopInt=8")
	if len(warnings) != 0 || got.Ports != "443,8443" || got.HopInterval != "8s" || got.MinHopInterval != "" || got.MaxHopInterval != "" {
		t.Fatalf("explicit overrides: %+v, %v", got, warnings)
	}
}

func TestOfficialFormat(t *testing.T) {
	l := Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-50000", ObfsType: "salamander", ObfsPassword: "fake-obfs", SNI: "real.example.com", Insecure: true, PinSHA256: pin, HopInterval: "30s", UpMbps: 50, DownMbps: 100, Name: "DE"}
	want := "hysteria2://fake-password@vpn.example.com:443,20000-50000/?insecure=1&obfs=salamander&obfs-password=fake-obfs&pinSHA256=" + pin + "&sni=real.example.com#DE"
	if got := l.String(); got != want {
		t.Fatalf("\n got %s\nwant %s", got, want)
	}
}

// Importers that parse the authority with a URL library (v2rayN and
// other System.Uri-based clients) need one port there; Incy also reads
// mport and mportHopInt.
func TestCompatFormat(t *testing.T) {
	l := Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "20000-50000, 60000", ObfsType: "salamander", ObfsPassword: "fake-obfs", PinSHA256: pin, Insecure: true, HopInterval: "45s"}
	s := l.Compat()
	if !strings.HasPrefix(s, "hysteria2://fake-password@vpn.example.com:20000/?") {
		t.Fatalf("authority: %s", s)
	}
	for _, p := range []string{"mport=20000-50000%2C60000", "mportHopInt=45", "pinSHA256=" + pin, "insecure=1", "obfs=salamander"} {
		if !strings.Contains(s, p) {
			t.Errorf("%s lacks %s", s, p)
		}
	}
	back, _ := parse(t, s)
	if back.Ports != "20000-50000,60000" || back.HopInterval != "45s" {
		t.Fatalf("%+v", back)
	}
	// Only an interval Parse takes back goes into the link.
	for _, d := range []string{"4s", "2h", "soon"} {
		l.HopInterval = d
		if s := l.Compat(); strings.Contains(s, "mportHopInt") {
			t.Errorf("%s: %s", d, s)
		}
	}
	// One port: nothing to add.
	one := Link{Host: "vpn.example.com", Ports: "443"}
	if one.Compat() != one.String() {
		t.Fatal(one.Compat())
	}
}

// Links as other clients and panels write them.
func TestParseForeign(t *testing.T) {
	cases := []struct {
		in   string
		want Link
		warn []string
	}{
		// HApp and Incy docs: multi-port in the authority.
		{"hy2://fake-password@vpn.example.com:1234,5000-6000,7044/?obfs=salamander&obfs-password=fake-obfs#HApp",
			Link{Name: "HApp", Auth: "fake-password", Host: "vpn.example.com", Ports: "1234,5000-6000,7044", ObfsType: "salamander", ObfsPassword: "fake-obfs"}, nil},
		// Incy: mport, mportHopInt, up/down, fp and alpn.
		{"hysteria2://fake-password@vpn.example.com:443?mport=443,5000-6000&mportHopInt=30&up=50&down=200&fp=chrome&alpn=h3&insecure=1&pinSHA256=" + pin,
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,5000-6000", HopInterval: "30s", UpMbps: 50, DownMbps: 200, Insecure: true, PinSHA256: pin}, nil},
		// v2rayN: extra ports in mport without the main one.
		{"hysteria2://fake-password@vpn.example.com:443?mport=20000-30000&peer=peer.example.com&allowInsecure=1",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000", SNI: "peer.example.com", Insecure: true}, nil},
		// The documented alias "ports".
		{"hy2://fake-password@vpn.example.com:443/?ports=443,20000-50000",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-50000"}, nil},
		// A "ports" HyRoute cannot read is left out, as before the alias
		// was supported (a bad mport is an error).
		{"hy2://fake-password@vpn.example.com:443/?ports=20000:30000",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443"},
			[]string{`ignored ports "20000:30000": bad port "20000:30000"`}},
		// mport wins; ports next to it is reported.
		{"hy2://fake-password@vpn.example.com:443/?mport=20000-30000&ports=1000-2000",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000"},
			[]string{"ignored parameter ports"}},
		// Xray: pcs and fm.
		{`hy2://fake-password@[2001:db8::1]:443?pcs=` + pin + `&fm={"udp":[{"type":"salamander","settings":{"password":"fake-obfs"}}]}`,
			Link{Auth: "fake-password", Host: "2001:db8::1", Ports: "443", ObfsType: "salamander", ObfsPassword: "fake-obfs", PinSHA256: pin}, nil},
		{`hy2://fake-password@host?fm={"udp":[{"type":"salamander","settings":{"password":"fake-obfs","packetSize":"600-1100"}}]}`,
			Link{Auth: "fake-password", Host: "host", Ports: "443", ObfsType: "gecko", ObfsPassword: "fake-obfs", MinPacketSize: 600, MaxPacketSize: 1100}, nil},
		{`hy2://fake-password@host?fm={"udp":[{"type":"gecko","settings":{"password":"fake-obfs","packetSize":900}}]}`,
			Link{Auth: "fake-password", Host: "host", Ports: "443", ObfsType: "gecko", ObfsPassword: "fake-obfs", MinPacketSize: 900, MaxPacketSize: 900}, nil},
		// No port: 443.
		{"hy2://fake-password@vpn.example.com",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443"}, nil},
		// Guesses and leftovers are reported.
		{"hy2://fake-password@vpn.example.com:443?obfs-password=fake-obfs&mportHopInt=soon&up=fast&foo=1&pinSHA256=abc",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443", ObfsType: "salamander", ObfsPassword: "fake-obfs", PinSHA256: "abc"},
			[]string{`ignored mportHopInt "soon": not a number of seconds`, `ignored up "fast": not a number of Mbps`, "obfs-password without obfs: assuming obfs=salamander", "pinSHA256 is not a 64-digit hex SHA-256: the certificate will never match", "ignored parameter foo"}},
		// Hop intervals Hysteria refuses (under 5s) or that overflow: the
		// link still works with the default.
		{"hy2://fake-password@vpn.example.com:443?mport=20000-30000&mportHopInt=4",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000"},
			[]string{`ignored mportHopInt "4": not between 5 and 3600 seconds`}},
		{"hy2://fake-password@vpn.example.com:443?mport=20000-30000&mportHopInt=9300000000",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000"},
			[]string{`ignored mportHopInt "9300000000": not between 5 and 3600 seconds`}},
		{"hy2://fake-password@vpn.example.com:443?mport=20000-30000&mportHopInt=0",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000"},
			[]string{`ignored mportHopInt "0": not between 5 and 3600 seconds`}},
		{"hy2://fake-password@vpn.example.com:443?mport=20000-30000&mportHopInt=5",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000", HopInterval: "5s"}, nil},
		{"hy2://fake-password@vpn.example.com:443?mport=20000-30000&mportHopInt=3600",
			Link{Auth: "fake-password", Host: "vpn.example.com", Ports: "443,20000-30000", HopInterval: "1h0m0s"}, nil},
	}
	for _, c := range cases {
		got, w := parse(t, c.in)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.in, got, c.want)
		}
		if !slices.Equal(w, c.warn) {
			t.Errorf("%s: warnings %q, want %q", c.in, w, c.warn)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"",
		"vpn.example.com:443",
		"vless://fake@vpn.example.com:443",
		"hy2://fake@:443",
		"hy2://fake@[2001:db8::1",
		"hy2://fake@[2001:db8::1]x",
		"hy2://fake@[[]",
		"hy2://fake@[[2001:db8::1]:443",
		"hy2://fake@vpn.example.com:0",
		"hy2://fake@vpn.example.com:http",
		"hy2://fake@vpn.example.com:500-400",
		"hy2://fake@vpn.example.com:443?mport=a-b",
		"hy2://fake@vpn.example.com:443?obfs=xor&obfs-password=x",
		"hy2://fake@vpn.example.com:443?obfs=salamander",
		`hy2://fake@host?fm={"udp":[{"type":"salamander","settings":{"password":"fake-obfs","packetSize":"0-3000"}}]}`,
		"hy2://fake@vpn.example.com:443?insecure=maybe",
		"hy2://fake%zz@vpn.example.com:443",
		"hy2://fake@vpn.example.com:443?a=%zz",
	} {
		if _, _, err := Parse(in); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
}

func TestNormalizePorts(t *testing.T) {
	for in, want := range map[string]string{
		"443":                      "443",
		"443,443":                  "443",
		"443,443,20000-30000":      "443,20000-30000",
		"20000-30000,443":          "443,20000-30000",
		"25000,20000-30000":        "20000-30000",
		"443, 444,445-500,499-600": "443-600",
		"1-65535,443":              "1-65535",
		"8443,443":                 "443,8443",
		"443,,444":                 "443,,444", // invalid: as is, without spaces
		" 0 , 1":                   "0,1",
	} {
		if got := NormalizePorts(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if got := NormalizePorts(want); got != want {
			t.Errorf("%q again: %q", want, got)
		}
	}
	// What HyRoute up to v1.3.0-beta.3 saved for a link (authority port,
	// then mport) is the same set as what the parser gives now.
	for _, c := range [][2]string{{"443", "443,20000-30000"}, {"25000", "20000-30000"}, {"443", "443"}, {"20000-30000", "25000-26000"}, {"443", " 20000-30000 "}} {
		if a, b := NormalizePorts(c[0]+","+c[1]), NormalizePorts(mergePorts(c[0], c[1])); a != b {
			t.Errorf("%q + %q: before %q, now %q", c[0], c[1], a, b)
		}
	}
}

func TestValidPin(t *testing.T) {
	colons := strings.ToUpper(strings.Join(splitEvery(pin, 2), ":"))
	for _, p := range []string{pin, colons, strings.ReplaceAll(colons, ":", "-")} {
		if !ValidPin(p) {
			t.Errorf("%s", p)
		}
	}
	for _, p := range []string{"", "abc", pin[:62], pin[:63] + "g"} {
		if ValidPin(p) {
			t.Errorf("%s", p)
		}
	}
}

func splitEvery(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

func FuzzParse(f *testing.F) {
	f.Add("hysteria2://fake@vpn.example.com:443,20000-50000/?obfs=salamander&obfs-password=x&sni=a&insecure=1&pinSHA256=" + pin + "#n")
	f.Add("hy2://u:p@[2001:db8::1]:443?mport=443,1000-2000&mportHopInt=5")
	f.Fuzz(func(t *testing.T, s string) {
		l, _, err := Parse(s)
		if err != nil {
			return
		}
		for _, out := range []string{l.String(), l.Compat()} {
			back, _, err := Parse(out)
			if err != nil {
				t.Fatalf("%q → %q: %v", s, out, err)
			}
			if back.Auth != l.Auth || back.Host != l.Host || back.ObfsPassword != l.ObfsPassword || back.PinSHA256 != l.PinSHA256 || back.Name != l.Name {
				t.Fatalf("%q → %q:\n%+v\n%+v", s, out, l, back)
			}
		}
	})
}

// A password with an unencoded '/', '?' or '#' (panels that do not encode
// base64 passwords) is the password whole: not a host «ab» with the rest
// of the password as a path, the query or the name.
func TestUnencodedPassword(t *testing.T) {
	for _, c := range []struct{ in, auth, name string }{
		{"hysteria2://ab/cd@vpn.example.com:443", "ab/cd", ""},
		{"hysteria2://ab?cd@vpn.example.com:443?sni=x.example#NL", "ab?cd", "NL"},
		{"hysteria2://ab#cd@vpn.example.com:443/?insecure=0#NL", "ab#cd", "NL"},
	} {
		l, _, err := Parse(c.in)
		if err != nil || l.Auth != c.auth || l.Host != "vpn.example.com" || l.Name != c.name {
			t.Errorf("%s: %+v %v", c.in, l, err)
			continue
		}
		if back, _, err := Parse(l.String()); err != nil || back.Auth != c.auth {
			t.Errorf("%s: round trip %+v %v", c.in, back, err)
		}
	}
	// An '@' in the query of a link without a password is no password.
	l, _, err := Parse("hysteria2://vpn.example.com:443/?obfs=salamander&obfs-password=a@b.example:1")
	if err != nil || l.Auth != "" || l.Host != "vpn.example.com" {
		t.Fatalf("%+v %v", l, err)
	}
}
