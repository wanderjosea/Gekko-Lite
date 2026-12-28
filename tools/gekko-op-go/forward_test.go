package main

import "testing"

func TestParseForwardSpecs(t *testing.T) {
	got, err := ParseForwardSpecs([]string{"1445:files.example:445", "10.42.1.5:3389"})
	if err != nil || len(got) != 2 || got[0].BindPort != 1445 || got[1].BindPort != 3389 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{}, {"files.example:445"}, {"80:files.example:8080"}, {"1445:a.example:80", "1445:b.example:81"}, {"x:y:z:q"}, {"1445:UPPER.example:445"}, {"0:files.example:445"}} {
		if _, err := ParseForwardSpecs(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
