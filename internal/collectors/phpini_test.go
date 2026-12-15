package collectors

import (
	"testing"
	"testing/fstest"
)

func TestExposePHPFollowsThePHPDefault(t *testing.T) {
	// PHP documents expose_php as on by default: an absent line means on.
	for ini, want := range map[string]bool{
		"":                        true,
		";expose_php = Off\n":     true,
		"expose_php = On\n":       true,
		"expose_php = 1\n":        true,
		"expose_php = \"On\"\n":   true,
		"expose_php = Off\n":      false,
		"expose_php = 0 ; note\n": false,
		"expose_php =\n":          false,
	} {
		fsys := fstest.MapFS{"opt/plesk/php/8.3/etc/php.ini": &fstest.MapFile{Data: []byte(ini)}}
		if got := phpIni(fsys)[0].(map[string]any)["expose_php"]; got != want {
			t.Errorf("%q: expose_php = %v, want %v", ini, got, want)
		}
	}
}

func TestPHPIniReadsTheAdditionalFiles(t *testing.T) {
	fsys := fstest.MapFS{
		"opt/plesk/php/8.3/etc/php.ini":               &fstest.MapFile{Data: []byte("expose_php = On\ndisable_functions =\n")},
		"opt/plesk/php/8.3/etc/php.d/00-first.ini":    &fstest.MapFile{Data: []byte("expose_php = On\n")},
		"opt/plesk/php/8.3/etc/php.d/99-security.ini": &fstest.MapFile{Data: []byte("expose_php = Off\ndisable_functions = exec\n")},
		"opt/plesk/php/8.4/etc/php.ini":               &fstest.MapFile{Data: []byte("expose_php = On\n")},
	}
	got := phpIni(fsys)
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if v := got[0].(map[string]any); v["expose_php"] != false || v["disable_functions_empty"] != false {
		t.Errorf("8.3: the last file must win: %v", v)
	}
	if v := got[1].(map[string]any); v["expose_php"] != true {
		t.Errorf("8.4: %v", v)
	}
}

func TestDisableFunctionsWrittenEmptyIsEmpty(t *testing.T) {
	for ini, want := range map[string]bool{
		"": true, "disable_functions =\n": true, "disable_functions = \"\"\n": true, "disable_functions = ; none\n": true,
		"disable_functions = exec,system\n": false, "disable_functions = \"exec\"\n": false,
	} {
		fsys := fstest.MapFS{"opt/plesk/php/8.3/etc/php.ini": &fstest.MapFile{Data: []byte(ini)}}
		if got := phpIni(fsys)[0].(map[string]any)["disable_functions_empty"]; got != want {
			t.Errorf("%q: disable_functions_empty = %v, want %v", ini, got, want)
		}
	}
}
