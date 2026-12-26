package ruleconv

import "testing"

func TestClashYAMLComments(t *testing.T) {
	text := `rules:
  - DOMAIN,one.example,DIRECT # local
  - 'DOMAIN,two.example,REJECT' # ads
  - "DOMAIN,three.example,Group #1" # keep the quoted hash
  - MATCH,DIRECT # default
`
	r, err := Convert(text, Auto)
	check(t, r, err, []string{"DIRECT: exact:one.example", "REJECT: exact:two.example", "Group #1: exact:three.example"}, "DIRECT")
	if len(r.Targets) != 3 || r.Targets[0].Kind != ToDirect || r.Targets[1].Kind != ToBlock || r.Targets[2].Kind != ToProxy {
		t.Fatalf("targets: %+v", r.Targets)
	}
}

func TestClashOnlyImportsTopLevelRules(t *testing.T) {
	text := `sub-rules:
  auxiliary:
    - DOMAIN,other.example,Other
rules:
  - DOMAIN,main.example,Proxy
  - MATCH,DIRECT
`
	r, err := Convert(text, Auto)
	check(t, r, err, []string{"Proxy: exact:main.example"}, "DIRECT")
	if r.Rules[0].Line != 5 {
		t.Fatalf("line = %d, want 5", r.Rules[0].Line)
	}
}

func TestClashRulesWithoutConfig(t *testing.T) {
	for _, text := range []string{
		"DOMAIN,one.example,Proxy\nMATCH,DIRECT",
		"- DOMAIN,one.example,Proxy # site\n- MATCH,DIRECT # default",
	} {
		r, err := Convert(text, Auto)
		check(t, r, err, []string{"Proxy: exact:one.example"}, "DIRECT")
	}
}

func TestClashEmptyRulesDoNotEnableSubRules(t *testing.T) {
	const nested = `sub-rules:
  auxiliary:
    - DOMAIN,other.example,Other
`
	for _, head := range []string{"rules:\n", "rules: []\n", "mode: direct\n", ""} {
		r, err := Convert(head+nested, Auto)
		if err == nil || len(r.Rules) != 0 || r.Default != "" {
			t.Errorf("header %q: %v, default %q, err %v", head, dump(r), r.Default, err)
		}
	}
}

func TestClashAliasedRules(t *testing.T) {
	text := `sub-rules:
  other:
    - DOMAIN,other.example,Other
shared: &main
  - DOMAIN,main.example,Proxy
  - MATCH,DIRECT
rules: *main
`
	r, err := Convert(text, Auto)
	check(t, r, err, []string{"Proxy: exact:main.example"}, "DIRECT")
}
